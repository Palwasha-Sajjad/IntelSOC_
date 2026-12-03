$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$q = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($request)))
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ([Environment]::MachineName -ine $q.machine -or $identity.Name -ine $q.account -or
    $identity.User.Value -cne $q.sid -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'identity'
}

function Get-PlainItem($path, [bool]$directory) {
    $item = Get-Item -LiteralPath $path -Force
    if ([bool]$item.PSIsContainer -ne $directory -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'storage' }
    $item
}

function Assert-ScanStorage($path, [bool]$directory) {
    $item = Get-PlainItem $path $directory
    $acl = Get-Acl -LiteralPath $path
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $allowed = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' })
    if ($owner -notin $trusted -or -not $acl.AreAccessRulesProtected -or $allowed.Count -eq 0 -or
        @($allowed | Where-Object { $_.IdentityReference.Value -notin $trusted }).Count) { throw 'acl' }
    $item
}

function Get-DefenderCommand {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='WinDefend'" -Property State,PathName
    if ($null -eq $service -or $service.State -cne 'Running' -or
        $service.PathName -notmatch '^"?([^"]+\\MsMpEng\.exe)"?$') { throw 'Defender service' }
    $platform = [IO.Path]::GetDirectoryName($Matches[1])
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if ($platform -ine (Join-Path $programFiles 'Windows Defender') -and
        $platform -notmatch ('^' + [regex]::Escape((Join-Path $programData 'Microsoft\Windows Defender\Platform')) +
            '\\[0-9.]+-[0-9]+$')) { throw 'Defender platform' }
    for ($parent = [IO.DirectoryInfo]::new($platform); $null -ne $parent; $parent = $parent.Parent) {
        $null = Get-PlainItem $parent.FullName $true
    }
    (Get-PlainItem (Join-Path $platform 'MpCmdRun.exe') $false).FullName
}

function Read-ScanTiming {
    if (-not [Diagnostics.Stopwatch]::IsHighResolution) { throw 'clock' }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime
    if ($null -eq $os.LastBootUpTime) { throw 'clock' }
    $boot = $os.LastBootUpTime.ToUniversalTime().Ticks
    $counter = [Diagnostics.Stopwatch]::GetTimestamp()
    @{boot=$boot; counter=$counter; frequency=[Diagnostics.Stopwatch]::Frequency; utc=[DateTime]::UtcNow.Ticks}
}

function Invoke-DefenderCommand($binary) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = [IO.Path]::GetDirectoryName($binary)
    $start.Arguments = '-Scan -ScanType 3 -File "' + $q.fixture + '" -DisableRemediation'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    if ([Diagnostics.Stopwatch]::GetTimestamp() -ge [long]$q.cutoff) { throw 'deadline' }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.StandardInput.Close()
        $out = $process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
        $err = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        $remaining = ([long]$q.cutoff - [Diagnostics.Stopwatch]::GetTimestamp()) / [long]$q.frequency
        if ($remaining -le 0 -or -not $process.WaitForExit([int][Math]::Floor($remaining * 1000))) {
            return $null
        }
        return $process.ExitCode
    } finally {
        $process.Dispose()
    }
}

function Get-ScanEvents {
    param([hashtable]$FilterHashtable, [string]$FilterXPath, [int]$Limit,
          [string]$LogName = $q.channel, [switch]$Oldest)
    try {
        if ($FilterHashtable) {
            Get-WinEvent -FilterHashtable $FilterHashtable -MaxEvents $Limit
        } else {
            Get-WinEvent -LogName $LogName -FilterXPath $FilterXPath -MaxEvents $Limit -Oldest:$Oldest
        }
    } catch {
        if ($_.FullyQualifiedErrorId -ne 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand') {
            throw
        }
    }
}

function Convert-ScanEvent($record, [string[]]$fields) {
    $xml = [xml]$record.ToXml()
    $data = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $name = [string]$field.Name
        if ($name -cin $fields) {
            $value = [string]$field.'#text'
            if ($data.ContainsKey($name) -or $value.Length -gt 384) { throw 'invalid scan event field' }
            $data[$name] = $value
        }
    }
    @{
        kind=[string]$record.Id; record_id=[long]$record.RecordId
        provider=[string]$record.ProviderName; channel=[string]$record.LogName
        time=[string]$xml.Event.System.TimeCreated.SystemTime; data=$data
    }
}

function Read-SecurityScan($created) {
    $binary = Get-DefenderCommand
    $format = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $from = $created.ToString($format, $culture)
    $until = $created.AddSeconds(120).ToString($format, $culture)
    $query = "*[System[EventID=4688 and TimeCreated[@SystemTime >= '$from' and @SystemTime < '$until']] and " +
        "EventData[Data[@Name='NewProcessName']='$binary']]"
    $candidates = @(Get-ScanEvents -LogName 'Security' -FilterXPath $query -Limit 65)
    if ($candidates.Count -gt 64) { throw 'Security event limit' }
    $arguments = '-Scan -ScanType 3 -File "' + $q.fixture + '" -DisableRemediation'
    $starts = @($candidates | Where-Object {
        $event = [xml]$_.ToXml()
        @($event.Event.EventData.Data | Where-Object {
            $_.Name -ceq 'CommandLine' -and
            $_.'#text' -iin @(('"' + $binary + '" ' + $arguments), ($binary + ' ' + $arguments))
        }).Count -eq 1
    })
    if ($starts.Count -eq 0) { return }
    if ($starts.Count -ne 1) { throw 'ambiguous Security scan start' }
    $event = [xml]$starts[0].ToXml()
    $field = @($event.Event.EventData.Data | Where-Object Name -CEQ 'NewProcessId')
    if ($field.Count -ne 1 -or $field[0].'#text' -cnotmatch '^0x[0-9a-fA-F]{1,16}$') { throw 'Security process ID' }
    $processId = $field[0].'#text'
    $record = [long]$starts[0].RecordId
    # A reuse of the PID before its exit cannot establish which instance ended.
    $query = "*[System[EventRecordID > $record] and ((System[EventID=4688] and " +
        "EventData[Data[@Name='NewProcessId']='$processId']) or (System[EventID=4689] and " +
        "EventData[Data[@Name='ProcessId']='$processId']))]"
    $next = Get-ScanEvents -LogName 'Security' -FilterXPath $query -Limit 1 -Oldest
    if ($null -eq $next) { return }
    if ($next.Id -ne 4689) { throw 'reused Security process ID' }
    Convert-ScanEvent $starts[0] @('NewProcessName','CommandLine','NewProcessId','SubjectLogonId',
        'SubjectUserSid','TargetUserSid','TargetLogonId','ParentProcessName')
    Convert-ScanEvent $next @('ProcessId','SubjectLogonId','SubjectUserSid','ProcessName','Status')
}

function Read-ScanObservation($fixture) {
    $hash = (Get-FileHash -LiteralPath $fixture.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $q.digest) { throw 'fixture' }
    $created = $fixture.CreationTimeUtc
    $records = @(Get-ScanEvents -FilterHashtable @{
        LogName=$q.channel; Id=1000; StartTime=$created; EndTime=$created.AddSeconds(120)
    } -Limit 65)
    if ($records.Count -gt 64) { throw 'event limit' }
    $starts = @($records | Where-Object {
        $event = [xml]$_.ToXml()
        @($event.Event.EventData.Data | Where-Object {
            $_.Name -ceq 'Scan Resources' -and $_.'#text' -iin @($q.fixture, ('file:_' + $q.fixture))
        }).Count -gt 0
    })
    if ($starts.Count -eq 0) {
        if ($q.securityFallback -ne $true) { return @{status='pending'} }
        $events = @(Read-SecurityScan $created)
        if ($events.Count -eq 0) { return @{status='pending'} }
        return Format-ScanObservation $created $hash 'windows_security' $events
    }
    if ($starts.Count -ne 1) { throw 'ambiguous start' }
    $event = [xml]$starts[0].ToXml()
    $scan = @($event.Event.EventData.Data | Where-Object { $_.Name -ceq 'Scan ID' })
    if ($scan.Count -ne 1 -or $scan[0].'#text' -cnotmatch '^\{[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}$') {
        throw 'scan ID'
    }
    $id = $scan[0].'#text'
    $query = "*[System[(EventID=1000 or EventID=1001 or EventID=1002 or EventID=1005)] and " +
        "EventData[Data[@Name='Scan ID']='$id']]"
    $matching = @(Get-ScanEvents -FilterXPath $query -Limit 3)
    if ($matching.Count -eq 1 -and $matching[0].RecordId -eq $starts[0].RecordId) {
        return @{status='pending'}
    }
    if ($matching.Count -ne 2 -or $starts[0].RecordId -notin $matching.RecordId) { throw 'ambiguous scan' }
    $events = foreach ($record in $matching) {
        $fields = @('Scan ID','SID','Scan Parameters')
        if ($record.Id -eq 1000) { $fields += 'Scan Resources' }
        Convert-ScanEvent $record $fields
    }
    Format-ScanObservation $created $hash 'defender_operational' @($events)
}

function Format-ScanObservation($created, $hash, $source, $events) {
    $format = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"
    $culture = [Globalization.CultureInfo]::InvariantCulture
    @{
        events=$events; digest=$hash; source=$source; created=$created.ToString($format, $culture)
        observed=[DateTime]::UtcNow.ToString($format, $culture)
    }
}

$programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$null = Get-PlainItem $programData $true
$root = Join-Path $programData 'IntelSOC-SSH-Scan'
$null = Assert-ScanStorage $root $true
if ([IO.Path]::GetDirectoryName($q.fixture) -ine $root -or
    [IO.Path]::GetFileName($q.fixture) -cnotmatch '^[0-9a-f]{32}\.txt$') { throw 'fixture path' }

switch -Exact ($q.phase) {
    'prepare' {
        if (Test-Path -LiteralPath $q.fixture) { throw 'claimed' }
        $null = Get-DefenderCommand
        if (-not (Get-WinEvent -ListLog $q.channel).IsEnabled) { throw 'Defender log' }
        $result = Read-ScanTiming
    }
    'execute' {
        $binary = Get-DefenderCommand
        $timing = Read-ScanTiming
        if ($timing.boot -ne $q.boot -or $timing.frequency -ne $q.frequency -or
            $timing.counter -lt $q.counter -or $timing.counter -ge $q.cutoff) { throw 'clock' }
        $elapsed = ($timing.counter - $q.counter) / $timing.frequency
        if ([Math]::Abs(($timing.utc - $q.utc) / 10000000.0 - $elapsed) -gt 1.0) { throw 'clock' }
        $bytes = [Text.Encoding]::ASCII.GetBytes("IntelSOC Windows Defender pilot fixture.`r`n")
        $security = [Security.AccessControl.FileSecurity]::new()
        $security.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
        $claim = [IO.FileStream]::new($q.fixture, [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None,
            4096, [IO.FileOptions]::WriteThrough, $security)
        try {
            $claim.Write($bytes, 0, $bytes.Length)
            $claim.Flush($true)
        } finally {
            $claim.Dispose()
        }
        if ((Get-FileHash -LiteralPath $q.fixture -Algorithm SHA256).Hash -ine $q.digest) { throw 'fixture' }
        $result = @{exit_code=(Invoke-DefenderCommand $binary)}
    }
    'observe' {
        $fixture = Assert-ScanStorage $q.fixture $false
        $result = Read-ScanObservation $fixture
    }
    'restart-review' {
        $stage = 'fixture_storage'
        try {
            $null = Assert-ScanStorage $q.fixture $false
            $stage = 'fixture_integrity'
            if ((Get-FileHash -LiteralPath $q.fixture -Algorithm SHA256).Hash -ine $q.digest) { throw 'fixture' }
            $stage = 'uptime_unavailable'
            Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class IntelSOCScanClock {
    [DllImport("kernel32.dll")]
    public static extern ulong GetTickCount64();
}
'@
            $result = @{uptime_ms=[IntelSOCScanClock]::GetTickCount64()}
        } catch {
            $result = @{review_error=$stage}
        }
    }
    default { throw 'operation' }
}
$wire = ConvertTo-Json -InputObject $result -Compress -Depth 5
if ($q.phase -ceq 'observe' -and [Text.Encoding]::UTF8.GetByteCount($wire + [Environment]::NewLine) -gt 3072) {
    throw 'scan observation output limit'
}
[Console]::Out.WriteLine($wire)
