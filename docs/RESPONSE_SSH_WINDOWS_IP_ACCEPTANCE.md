# Windows SSH IP block and reversal acceptance

Use the existing isolated acceptance database, private dashboard, SSH worker
account, and enrolled SSH configuration for **AYESHA-PC-290**. Keep the
independent local console available. Choose one authorized private test peer
outside all management and recovery networks. Configure those protected
networks in the isolated response policy. Enable the IP profile only in the
isolated backend and worker PowerShell sessions.

## Controlled Tailscale demonstration

Use the pinned SSH profile and the isolated PostgreSQL listener at
`127.0.0.1:25433` for `intelsoc_response_acceptance`. Keep automatic response
disabled. Use a manual request and obtain a recorded administrator approval.
Verify the exact address independently from the disposable peer's console
before setting `INTELSOC_SSH_TEST_BLOCK_IP`. Confirm it belongs to the approved
peer and is separate from the current Tailscale underlay and relay path, SSH,
DNS, telemetry, and recovery connectivity. Keep the endpoint's independent
local console available. If the peer or path cannot be established, pause.

Retain the exact protected overlay, management, DNS, and recovery addresses
and management and telemetry domains in the isolated policy. Administrator
approval cannot override target protection. Keep the native expiry mechanism
ready. Before any planned network change, reverse active blocks and verify
that their owned rules are absent from ActiveStore and PersistentStore.
These controls reduce risk. An unexpected Tailscale underlay or relay change
while a full block is active can still interrupt management.

## Prepare expiry on AYESHA-PC-290

On Pareezyy, get the public source digest and transfer the script.

```powershell
Get-FileHash -LiteralPath .\backend\app\response\ssh_windows_ip.ps1 -Algorithm SHA256
```

On AYESHA-PC-290, in elevated Windows PowerShell 5.1, run the block below once.
The existing `IntelSOC-SSH-Acceptance` directory is from Batch 03A.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'AYESHA-PC-290' -or [Environment]::SystemDirectory -ine 'C:\Windows\System32' -or
    -not [Environment]::Is64BitProcess) { throw 'Expected AYESHA-PC-290 and 64-bit Windows PowerShell' }
$source = Read-Host 'Absolute path to transferred ssh_windows_ip.ps1'
$sha = (Read-Host 'SHA-256 from Pareezyy').ToLowerInvariant()
if ($sha -cnotmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ine $sha) {
    throw 'Script SHA-256 mismatch'
}
$data = [Environment]::GetFolderPath('CommonApplicationData')
if ((Get-Item -LiteralPath $data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe ProgramData path' }
$parent = Join-Path $data 'IntelSOC-SSH-Acceptance'
$root = Join-Path $parent 'ip'
$trusted = 'S-1-5-18','S-1-5-32-544'
$acl = Get-Acl -LiteralPath $parent
if ((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint -or
    -not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
    @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
      Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted }).Count) {
    throw 'The Batch 03A parent is not protected'
}
if (Test-Path -LiteralPath $root) { throw 'Existing IP state requires review before any replacement' }
$folder = [Security.AccessControl.DirectorySecurity]::new()
$folder.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
[IO.DirectoryInfo]::new($root).Create($folder)
$expiry = Join-Path $root 'expiry.ps1'
Copy-Item -LiteralPath $source -Destination $expiry
$lock = Join-Path $root 'writer.lock'
New-Item -ItemType File -Path $lock | Out-Null
$file = [Security.AccessControl.FileSecurity]::new()
$file.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
foreach ($path in $expiry,$lock) { Set-Acl -LiteralPath $path -AclObject $file }
$task = 'IntelSOC-SSH-IP-readiness'
if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw 'Readiness task already exists' }
$arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $expiry + '" -CheckExpiry'
$runner = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $arguments
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -TaskPath '\' -Action $runner -Settings $settings -User SYSTEM -RunLevel Highest | Out-Null
$saved = (Get-ScheduledTask -TaskName $task -TaskPath '\').Settings
if ($saved.DisallowStartIfOnBatteries -ne $false -or $saved.StopIfGoingOnBatteries -ne $false) { throw 'Battery settings did not persist' }
Start-ScheduledTask -TaskName $task -TaskPath '\'
$marker = Join-Path $root "ready-$sha"
for ($i=0; $i -lt 20 -and -not (Test-Path -LiteralPath $marker); $i++) { Start-Sleep -Seconds 1 }
if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) {
    Get-ScheduledTaskInfo -TaskName $task -TaskPath '\'
    throw 'SYSTEM expiry runner readiness failed'
}
Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false
'ExpiryRunnerReady=True'
```

This readiness task performs no firewall changes. If policy prevents the
script from running, leave the IP profile disabled.

## Resume a partially installed runner

Transfer the updated `ssh_windows_ip.ps1` and obtain its SHA-256 from
Pareezyy as above. Run the following in elevated Windows PowerShell 5.1 on
AYESHA-PC-290. Use this only before the first IP job. It retains the existing
protected directory and writer lock. It updates the prior readiness task or
recreates it if the successful readiness procedure already removed it.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'AYESHA-PC-290' -or [Environment]::SystemDirectory -ine 'C:\Windows\System32' -or
    -not [Environment]::Is64BitProcess) { throw 'Expected AYESHA-PC-290 and 64-bit Windows PowerShell' }
$source = (Resolve-Path -LiteralPath (Read-Host 'Updated transferred expiry script path')).Path
$sha = (Read-Host 'Updated script SHA-256 from Pareezyy').Trim().ToLowerInvariant()
if ($sha -cnotmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ine $sha) {
    throw 'Script SHA-256 mismatch'
}
if ((Get-Item -LiteralPath $source -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or
    (Get-Item -LiteralPath $source -Stream Zone.Identifier -ErrorAction SilentlyContinue)) {
    throw 'Use an approved local transfer. Preserve any internet-zone label and follow site policy.'
}
$data = [Environment]::GetFolderPath('CommonApplicationData')
$parent = Join-Path $data 'IntelSOC-SSH-Acceptance'
$root = Join-Path $parent 'ip'
$expiry = Join-Path $root 'expiry.ps1'
if ($source -ieq $expiry) { throw 'Supply the newly transferred source, separate from the installed file' }
if (Get-Item -LiteralPath $expiry -Stream Zone.Identifier -ErrorAction SilentlyContinue) {
    throw 'The installed script has an origin label that requires review'
}
$trusted = 'S-1-5-18','S-1-5-32-544'
if ((Get-Item -LiteralPath $data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe ProgramData path' }
foreach ($path in $parent,$root,$expiry,(Join-Path $root 'writer.lock')) {
    $item = Get-Item -LiteralPath $path -Force
    $acl = Get-Acl -LiteralPath $path
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or
        ($item.PSIsContainer -and -not $acl.AreAccessRulesProtected) -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
        @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
          Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted }).Count) {
        throw "Protected storage check failed for $path"
    }
}
if (@(Get-ChildItem -LiteralPath $root -Force | Where-Object Extension -in '.json','.claim').Count) {
    throw 'Existing IP jobs require review before runner replacement'
}
$name = 'IntelSOC-SSH-IP-readiness'
$exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$oldArgs = '-NoProfile -NonInteractive -File "' + $expiry + '" -CheckExpiry'
$newArgs = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $expiry + '" -CheckExpiry'
$task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
if (($null -ne $task -and ($task.State -ne 'Ready' -or $task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -or
    $task.Actions.Count -ne 1 -or $task.Triggers.Count -ne 0 -or $task.Actions[0].Execute -ine $exe -or
    $task.Actions[0].Arguments -cnotin @($oldArgs,$newArgs))) -or
    @(Get-ScheduledTask | Where-Object { $_.TaskName -like 'IntelSOC-SSH-IP-*' -and $_.TaskName -ne $name }).Count) {
    throw 'Unexpected readiness or expiry task configuration'
}
$marker = Join-Path $root "ready-$sha"
if (Test-Path -LiteralPath $marker) { throw 'This runner already has a readiness marker. Preserve it and review the task state.' }
$originalAcl = (Get-Acl -LiteralPath $expiry).Sddl
$bytes = [IO.File]::ReadAllBytes($source)
[IO.File]::WriteAllBytes($expiry,$bytes)
if ((Get-Acl -LiteralPath $expiry).Sddl -cne $originalAcl -or
    (Get-FileHash -LiteralPath $expiry -Algorithm SHA256).Hash -ine $sha -or
    (Get-Item -LiteralPath $expiry -Stream Zone.Identifier -ErrorAction SilentlyContinue)) {
    throw 'Installed script integrity, ACL, or zone check failed'
}
$action = New-ScheduledTaskAction -Execute $exe -Argument $newArgs
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
if ($null -eq $task) {
    Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Settings $settings -User SYSTEM -RunLevel Highest | Out-Null
} else {
    Set-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Settings $settings | Out-Null
}
$saved = (Get-ScheduledTask -TaskName $name -TaskPath '\').Settings
if ($saved.DisallowStartIfOnBatteries -ne $false -or $saved.StopIfGoingOnBatteries -ne $false) { throw 'Battery settings did not persist' }
$started = (Get-Date).AddSeconds(-2)
Start-ScheduledTask -TaskName $name -TaskPath '\'
for ($i=0; $i -lt 25; $i++) {
    $info = Get-ScheduledTaskInfo -TaskName $name -TaskPath '\'
    if ($info.LastRunTime -ge $started -and (Get-ScheduledTask -TaskName $name -TaskPath '\').State -ne 'Running') { break }
    Start-Sleep -Seconds 1
}
$info = Get-ScheduledTaskInfo -TaskName $name -TaskPath '\'
if ($info.LastRunTime -lt $started -or $info.LastTaskResult -ne 0 -or
    (Get-ScheduledTask -TaskName $name -TaskPath '\').State -ne 'Ready' -or
    -not (Test-Path -LiteralPath $marker -PathType Leaf) -or
    (Get-Item -LiteralPath $marker).Length -ne 1 -or [IO.File]::ReadAllBytes($marker)[0] -ne 1) {
    $info | Select-Object LastRunTime, LastTaskResult
    throw 'SYSTEM expiry readiness was not established'
}
Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
'ExpiryRunnerReady=True'
```

The task-local `RemoteSigned` setting leaves machine and user policies in
place. The script also rejects stricter explicit policies under SYSTEM
before making changes. Use the updated source on Pareezyy so future expiry
tasks use the same setting and require the updated script's marker.

## Run an approved block and reversal from Pareezyy

In the existing isolated backend and verified SSH worker environment, set
the following values. Restart only the isolated API if needed to load the
updated source and settings. Reuse the existing public-key directory.

```powershell
$env:INTELSOC_SSH_DISPOSABLE_DEVICE = ([guid](Read-Host 'AYESHA-PC-290 acceptance device UUID')).ToString()
$env:INTELSOC_SSH_TEST_BLOCK_IP = Read-Host 'Exact approved private test peer IP'
```

Create a manual `block_ip` request for the exact IP and use a duration
within policy between 120 and 900 seconds. Obtain separate administrator
approval, wait for `QUEUED`, then use the existing
`POST /api/v1/response/ssh/actions/{action_id}/assign` private route.

From `backend` under the verified worker account, run once after checking
the assigned action and device.

```powershell
$action = [guid](Read-Host 'Approved and assigned action UUID')
& .\.venv\Scripts\python.exe -B -m app.workers.response_ssh_worker `
    --process-disposable-action $action --public-keys $env:INTELSOC_SSH_WINDOWS_PUBLIC_KEYS
```

Expect `SUCCEEDED / postcondition_verified`. Confirm the test peer effect
and continued SSH connectivity. In the private dashboard tab's browser
console, explicitly approve one reversal against the successful original.
Do this before the block expires.

```javascript
const id = prompt("Successful original block action UUID");
const job = prompt("Successful original SSH job UUID");
const reason = prompt("Administrator reason for reversing this block");
if (![id, job].every(v => /^[\da-f-]{36}$/i.test(v ?? "")) || !reason?.trim()) throw new Error("Missing reversal input");
const response = await fetch("/api/v1/response/ssh/actions/" + id + "/jobs/" + job + "/reverse-ip", {
  method: "POST", credentials: "same-origin",
  headers: {"Content-Type": "application/json"}, body: JSON.stringify({reason})
});
console.log(response.status, await response.json());
```

HTTP 201 provides the already assigned reversal action UUID. Use it in the
same one-shot worker command. Expect both owned rules absent in ActiveStore
and PersistentStore, the test peer restored, and SSH still reachable.

For expiry acceptance, separately request and approve a fresh block, let
its registered task run, and verify both exact rules have disappeared
while unrelated rules remain. Relaunching an original action is prohibited
by its job and marker. For `UNKNOWN`, preserve claims, recovery records and
tasks. The existing private quiescence-review route requires an unlocked
job marker and absence from both policy stores before releasing the device
barrier. The historical outcome remains UNKNOWN.

The expiry task can start and continue on battery. It has a startup trigger
and a one-time trigger with an end boundary so Windows can catch up after
sleep. An early startup leaves the block in place until its recorded expiry.
Test the battery, sleep-past-expiry and restart-past-expiry cases separately with
approved test blocks. A missed time trigger can run after a scheduler delay.


### Reconcile the third UNKNOWN acceptance job

On AYESHA-PC-290, use an elevated local PowerShell console to read the
protected record and check expiry. Leave the task, record and claim in
place. This check performs no firewall changes.

```powershell
$ErrorActionPreference = 'Stop'
$owner = '2304c154d7d745fe91f35efda7e4284b'
$job = 'cd416e5304f241febb9640d3ce1a9f95'
$directory = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'IntelSOC-SSH-Acceptance\ip'
$recordPath = Join-Path $directory "$owner.json"
$claimPath = Join-Path $directory "$job.claim"
$claim = [IO.File]::Open($claimPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
try {
    if ($claim.Length -ne 1 -or $claim.ReadByte() -ne 1) { throw 'Invalid execution claim marker' }
} finally { $claim.Dispose() }
$record = [IO.File]::ReadAllText($recordPath) | ConvertFrom-Json
if ($record.owner -cne $owner -or $record.token -cne $job -or $record.ip -cne '192.168.1.3') {
    throw 'Unexpected ownership record'
}
$expires = [DateTime]::new([long]$record.expires, [DateTimeKind]::Utc)
"ExpiryUTC=$($expires.ToString('o'))"
if ([DateTime]::UtcNow -lt $expires) { throw 'Wait until the recorded expiry has passed' }
$task = Get-ScheduledTaskInfo -TaskName "IntelSOC-SSH-IP-$owner" -TaskPath '\'
$task | Select-Object LastRunTime, LastTaskResult
if ($task.LastRunTime.ToUniversalTime() -lt $expires -or $task.LastTaskResult -ne 0) {
    throw 'Wait for a successful expiry run after the recorded deadline'
}
$names = @("intelsoc_response_${owner}_in", "intelsoc_response_${owner}_out")
foreach ($store in 'ActiveStore', 'PersistentStore') {
    $found = @(Get-NetFirewallRule -PolicyStore $store | Where-Object { $_.Name -in $names })
    "$store matching rules=$($found.Count)"
    if ($found.Count) { throw "Owned rules still present in $store. Review the expiry task before reconciliation." }
}
```

Once expiry and both stores have been verified, reload the updated
**isolated API** on Pareezyy using the same IP acceptance profile, device,
public-key directory and database. The review route runs the SSH observer
in the API process. Leave the endpoint expiry runner installed.

Use the private isolated dashboard's browser console as an active
administrator. The review can take up to 60 seconds for two separate
read-only SSH calls. Each has a 30-second cap. The backend independently
checks that the claim is unlocked and the exact rules are absent.
Record the actual local expiry evidence in the review reason.

```javascript
const reason = prompt("Administrator reason, including observed expiry and both firewall store results");
if (!reason?.trim()) throw new Error("An evidence review reason is required");
const response = await fetch("/api/v1/response/ssh/actions/2304c154-d7d7-45fe-91f3-5efda7e4284b/jobs/cd416e53-04f2-41fe-bb96-40d3ce1a9f95/quiescence-review", {
  method: "POST", credentials: "same-origin",
  headers: {"Content-Type": "application/json"}, body: JSON.stringify({reason})
});
const result = await response.json();
console.log({http: response.status, state: result.state, reconciled_at: result.reconciled_at});
```

Expect HTTP 200, state UNKNOWN and a populated reconciliation timestamp.
If review returns HTTP 409 again, preserve the job and check the isolated
API log for the job UUID. `stage=eligibility` reports the job state,
expired claim requirement, scope or current SSH configuration revision.
`stage=claim` reports SSH timeout, transport, protected marker, lock or
ownership errors. `stage=inventory` reports timeout, transport, malformed
inventory or a firewall state mismatch. `stage=commit` reports changes
or stale evidence after observation. Correct the specific prerequisite
before requesting another review. After reconciliation clears the
device barrier, use the procedure above for one fresh `block_ip` on
device `bd4e32bb-274a-48c4-9379-ae430391cfc7` and target `192.168.1.3`.
Allow enough of the permitted mitigation duration to verify the block and
dispatch its separately authorized ownership-bound `unblock_ip` before
automatic expiry. Keep the phone awake and verify baseline reachability
before the action. Confirm that the block and reversal each independently
reach `SUCCEEDED / postcondition_verified`, and that the phone connection
is restored while the authorized SSH management path stays reachable.
Use the updated isolated API and one-shot worker. The installed expiry
script and its pin stay intact.


### Clean up the confirmed disconnected SSH sessions after job ea9d534d

Pause the isolated one-shot worker and close other SSH sessions to
AYESHA-PC-290. Use local consoles for both steps. Preserve the SSH service
and all endpoint records.

On Pareezyy, the original inert EOF diagnostic left local client PID
31868 open. In elevated PowerShell, recheck that the PID still runs the
exact diagnostic before stopping it. If it has already exited, continue
to the endpoint check.

```powershell
$ErrorActionPreference = 'Stop'
$p = Get-CimInstance Win32_Process -Filter 'ProcessId=31868'
if ($p) {
    $fixture = "[Console]::Out.WriteLine('inert_loader_reply')" + [char]10
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($fixture))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
    if ($p.Name -ine 'ssh.exe' -or $p.ParentProcessId -ne 3704 -or
        -not $p.CommandLine.Contains('intelsoc-ssh-readonly-') -or
        $p.CommandLine -notmatch '(?i)-EncodedCommand\s+([A-Za-z0-9+/=]+)') { throw 'Local client identity changed' }
    $loader = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1]))
    if (-not $loader.Contains($hash) -or -not $loader.Contains('[Console]::In.ReadToEnd()')) {
        throw 'Local client is not the inert diagnostic'
    }
    Stop-Process -Id 31868
}
```

On AYESHA-PC-290, run the following from an elevated **local** PowerShell
console. It validates each confirmed PowerShell leaf by creation time,
owner, and loader signature, walks only its recorded ancestors and leaves
the main service out of the cleanup set. It stops on PID reuse, an
unexpected child or any established SSH connection. Review the preview
before confirming.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'AYESHA-PC-290') { throw 'Wrong endpoint' }
$service = Get-CimInstance Win32_Service -Filter "Name='sshd'"
if ($service.ProcessId -ne 7180 -or $service.State -ne 'Running') { throw 'SSH service identity changed' }
function Assert-NoSshConnections {
    if (@(Get-NetTCPConnection | Where-Object { $_.LocalPort -eq 22 -and $_.State -eq 'Established' }).Count) {
        throw 'Established SSH connection present. Close it before continuing.'
    }
}
Assert-NoSshConnections
$confirmed = @(
    @{ Chain = @(14420,5132,17092,7928); Start = '2026-12-03T04:21:57.1574920Z' },
    @{ Chain = @(14484,14008,3376,23164); Start = '2026-12-03T06:05:02.2016990Z' },
    @{ Chain = @(19040,26912,21284,24720); Start = '2026-12-03T06:09:55.6106700Z' },
    @{ Chain = @(31644,27304,25576,32392); Start = '2026-12-03T06:20:26.7478160Z' },
    @{ Chain = @(17132,6792); Start = '2026-12-03T06:21:37.6808300Z' }
)
$byId = @{}
Get-CimInstance Win32_Process | ForEach-Object { $byId[[int]$_.ProcessId] = $_ }
$victims = @(foreach ($entry in $confirmed) {
    $leaf = $byId[[int]$entry.Chain[0]]
    if (-not $leaf) { continue }
    if ($leaf.Name -ine 'powershell.exe' -or $leaf.CreationDate.ToUniversalTime().ToString('o') -cne $entry.Start -or
        $leaf.CommandLine -notmatch '(?i)-EncodedCommand\s+([A-Za-z0-9+/=]+)') { throw 'PowerShell identity changed' }
    $loader = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1]))
    $owner = Invoke-CimMethod -InputObject $leaf -MethodName GetOwner
    if ($owner.ReturnValue -ne 0 -or $owner.User -ine 'intelsoc-ssh' -or
        -not $loader.Contains('[Console]::In.ReadToEnd()') -or -not $loader.Contains('if($actual -ine')) {
        throw 'Unexpected PowerShell owner or loader'
    }
    for ($i = 0; $i -lt $entry.Chain.Count; $i++) {
        $item = $byId[[int]$entry.Chain[$i]]
        if (-not $item) { break }
        $image = if ($i -eq 0) { 'powershell.exe' } elseif ($i -eq 1) { 'cmd.exe' } else { 'sshd.exe' }
        if ($item.Name -ine $image -or $item.ProcessId -eq $service.ProcessId) { throw 'Unexpected ancestor' }
        if ($i + 1 -lt $entry.Chain.Count) {
            $expectedParent = $entry.Chain[$i+1]
            if ($item.ParentProcessId -ne $expectedParent) { throw 'Process ancestry changed' }
            $parent = $byId[[int]$expectedParent]
            if ($parent -and $parent.CreationDate -gt $item.CreationDate) { throw 'Ancestor PID reused' }
        } elseif ($item.Name -ieq 'sshd.exe' -and $item.ParentProcessId -ne $service.ProcessId) {
            throw 'SSH service parent changed'
        }
        $item
    }
})
$ids = @($victims.ProcessId)
if (@($byId.Values | Where-Object { $_.ParentProcessId -in $ids -and $_.ProcessId -notin $ids }).Count) {
    throw 'Unexpected descendant. Review before stopping any process.'
}
$victims | Select-Object ProcessId,Name,ParentProcessId,CreationDate
if ($victims.Count -and (Read-Host 'Type STOP CONFIRMED SSH SESSIONS to stop the listed processes') -ceq 'STOP CONFIRMED SSH SESSIONS') {
    Assert-NoSshConnections
    foreach ($item in $victims) {
        $current = Get-CimInstance Win32_Process -Filter "ProcessId=$($item.ProcessId)"
        if ($current) {
            if ($current.CreationDate -ne $item.CreationDate -or $current.Name -ine $item.Name) { throw 'PID was reused' }
            Stop-Process -Id $item.ProcessId
        }
    }
    Get-Service sshd
}
```

Expect the main SSH service to remain Running. Use the updated isolated
worker for a fresh, separately approved action. The denied job does
not get replayed. No endpoint script deployment is needed.


### Recover UNKNOWN reversal 174de3b0-2c97-4565-b1e1-7431fb4385ad

On AYESHA-PC-290, the confirmed disconnected reversal branch is
PowerShell PID 20508, parent CMD 26236, SSH child 1692, and SSH session
8244 under the SSH service PID 7180. If cleanup is needed, use the
guarded elevated **endpoint** cleanup block above with only this
entry in its $confirmed array. Skip the earlier Pareezyy diagnostic
cleanup unless it is independently still needed.

```powershell
$confirmed = @(
    @{ Chain = @(20508,26236,1692,8244); Start = '2026-12-03T06:38:08.7462340Z' }
)
```

Wait for the original block's automatic expiry at 11:50:10.944 PKT.
At the elevated local Windows console, verify the original record,
expiry task, and absence from both policy stores.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'AYESHA-PC-290') { throw 'Wrong endpoint' }
$owner = '3c228cabb94040fbb23a07e4ef7bec90'
$original = '24cdd17491134582b6e8d012b06c3691'
$reversal = '174de3b02c974565b1e17431fb4385ad'
$root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'IntelSOC-SSH-Acceptance\ip'
$record = Get-Content -LiteralPath (Join-Path $root "$owner.json") -Raw | ConvertFrom-Json
if ($record.owner -cne $owner -or $record.token -cne $original -or $record.ip -cne '192.168.1.3') { throw 'Record binding mismatch' }
$expiry = [DateTime]::new([long]$record.expires,[DateTimeKind]::Utc)
if ([DateTime]::UtcNow -lt $expiry) { throw 'Original block has not expired' }
$task = Get-ScheduledTaskInfo -TaskName "IntelSOC-SSH-IP-$owner" -TaskPath '\'
if ($task.LastRunTime.ToUniversalTime() -lt $expiry -or $task.LastTaskResult -ne 0) { throw 'Expiry task has not succeeded after the recorded deadline' }
$names = @("intelsoc_response_${owner}_in", "intelsoc_response_${owner}_out")
foreach ($store in 'ActiveStore','PersistentStore') {
    $owned = @(Get-NetFirewallRule -PolicyStore $store | Where-Object Name -in $names)
    if ($owned.Count) { throw "Owned rules still present in $store" }
    "$store owned rules=0"
}
"ReversalMarkerPresent=$(Test-Path -LiteralPath (Join-Path $root "$reversal.claim"))"
```

Load the updated code in the **isolated API** with the same IP
acceptance profile. In the private dashboard's browser console, as
an active administrator, submit one review:

```javascript
const reason = prompt("Administrator evidence review reason, including verified expiry and both empty policy stores");
if (!reason?.trim()) throw new Error("A review reason is required");
const response = await fetch("/api/v1/response/ssh/actions/ff2a5883-32bc-4607-9bd1-572a0b660261/jobs/174de3b0-2c97-4565-b1e1-7431fb4385ad/quiescence-review", {
  method: "POST", credentials: "same-origin",
  headers: {"Content-Type": "application/json"}, body: JSON.stringify({reason})
});
const result = await response.json();
console.log({http: response.status, state: result.state, reconciled_at: result.reconciled_at});
```

Expect HTTP 200, historical state UNKNOWN and a populated
reconciled_at. The backend verifies the expired claim and original
ownership. If the reversal marker is missing, the endpoint validates
the original marker and expiry under the native writer lock and
confirms the reversal marker is absent. A separate inventory must
then confirm that neither policy store contains the owned rules.
For a fresh manual reversal acceptance, create a new approved block.
After independently verified block success, separately authorize its
ownership-bound reversal and dispatch it before automatic expiry.
