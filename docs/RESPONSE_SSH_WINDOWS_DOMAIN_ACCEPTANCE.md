# Windows SSH domain sinkhole and reversal acceptance

Use the isolated acceptance database and the existing pinned SSH configuration
for **AYESHA-PC-290**. Keep its local console available. Use one unused reserved
`.test` hostname outside the management and recovery domains listed in the
isolated response policy. In the private policy editor, populate at least
one genuine management or recovery DNS name in
`protected_management_endpoints.domains` or `protected_recovery_endpoints.domains`.
SSH domain planning fails closed when both are empty. Keep the test
hostname outside those names and all their subdomains. No database migration
is needed for Batch 03B.

## Stage the domain expiry runner

Transfer `backend/app/response/ssh_windows_domain.ps1` byte for byte from
Pareezyy. Get its SHA-256 and the current `ssh_windows_ip.ps1` SHA-256 with
`Get-FileHash` on Pareezyy. On AYESHA-PC-290, use elevated 64-bit Windows
PowerShell 5.1. The existing IP expiry helper stays installed and pinned.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'AYESHA-PC-290' -or [Environment]::SystemDirectory -ine 'C:\Windows\System32' -or
    -not [Environment]::Is64BitProcess) { throw 'Expected AYESHA-PC-290 and 64-bit Windows PowerShell' }
$source = (Resolve-Path -LiteralPath (Read-Host 'Transferred domain script path')).Path
$sha = (Read-Host 'Domain script SHA-256 from Pareezyy').Trim().ToLowerInvariant()
$helper = (Read-Host 'IP runner SHA-256 from Pareezyy').Trim().ToLowerInvariant()
$data = [Environment]::GetFolderPath('CommonApplicationData')
$parent = Join-Path $data 'IntelSOC-SSH-Acceptance'
$ip = Join-Path $parent 'ip\expiry.ps1'
$root = Join-Path $parent 'domain'
if ($sha -cnotmatch '^[a-f0-9]{64}$' -or $helper -cnotmatch '^[a-f0-9]{64}$' -or
    (Get-FileHash -LiteralPath $source).Hash -ine $sha -or (Get-FileHash -LiteralPath $ip).Hash -ine $helper -or
    (Get-Item -LiteralPath $source -Stream Zone.Identifier -ErrorAction SilentlyContinue)) { throw 'Script trust check failed' }
$trusted = 'S-1-5-18','S-1-5-32-544'
foreach ($path in @($data,$parent)) {
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe path' }
}
$acl = Get-Acl -LiteralPath $parent
if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
    @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted
    }).Count) { throw 'Acceptance directory is not protected' }
$task = 'IntelSOC-SSH-Domain-readiness'
if ((Test-Path -LiteralPath $root) -or (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue)) {
    throw 'Preserve existing domain state and review before proceeding'
}
$folder = [Security.AccessControl.DirectorySecurity]::new()
$folder.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
[IO.DirectoryInfo]::new($root).Create($folder)
$expiry = Join-Path $root 'expiry.ps1'
Copy-Item -LiteralPath $source -Destination $expiry
$lock = Join-Path $root 'writer.lock'
New-Item -ItemType File -Path $lock | Out-Null
$file = [Security.AccessControl.FileSecurity]::new()
$file.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
foreach ($path in @($expiry,$lock)) { Set-Acl -LiteralPath $path -AclObject $file }
if ((Get-FileHash -LiteralPath $expiry).Hash -ine $sha) { throw 'Installed domain script hash mismatch' }
$arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $expiry +
             '" -CheckDomainExpiry -IPHelperDigest ' + $helper
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument $arguments
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -TaskPath '\' -Action $action -Settings $settings -User SYSTEM -RunLevel Highest | Out-Null
$saved = (Get-ScheduledTask -TaskName $task -TaskPath '\').Settings
if ($saved.DisallowStartIfOnBatteries -ne $false -or $saved.StopIfGoingOnBatteries -ne $false) { throw 'Battery settings failed' }
Start-ScheduledTask -TaskName $task -TaskPath '\'
$marker = Join-Path $root "ready-$sha"
for ($i=0; $i -lt 30; $i++) {
    if ((Test-Path -LiteralPath $marker -PathType Leaf) -and (Get-ScheduledTask -TaskName $task -TaskPath '\').State -eq 'Ready') { break }
    Start-Sleep -Seconds 1
}
if (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or
    (Get-ScheduledTaskInfo -TaskName $task -TaskPath '\').LastTaskResult -ne 0 -or
    (Get-Item -LiteralPath $marker -Force).Length -ne 1 -or [IO.File]::ReadAllBytes($marker)[0] -ne 1) {
    throw 'Domain SYSTEM readiness not established'
}
Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false
'DomainExpiryRunnerReady=True'
```

Readiness opens the hosts file to check access and releases it without
writing. The runner requires local NTFS, trusted ACLs, a single-link hosts
file, strict UTF-8 and complete lines before a new action.

## Run one approved pair

On Pareezyy, in the existing isolated API and worker configuration, set
`INTELSOC_SSH_TEST_DOMAIN` to the approved reserved hostname and retain
`INTELSOC_SSH_DISPOSABLE_DEVICE` for AYESHA-PC-290. Keep the IP profile
variable `INTELSOC_SSH_TEST_BLOCK_IP` unset in these domain acceptance
processes. Open the private dashboard with the updated isolated API.

Create a manual `sinkhole_domain` request with the exact `domain` and
`profile: "hosts"`, using a permitted duration of 120–900 seconds. Obtain a
separate administrator approval. Once queued, assign it through
`POST /api/v1/response/ssh/actions/{action_id}/assign`.

```powershell
$action = [guid](Read-Host 'Approved and assigned action UUID')
& .\.venv\Scripts\python.exe -B -m app.workers.response_ssh_worker `
    --process-disposable-action $action --public-keys $env:INTELSOC_SSH_WINDOWS_PUBLIC_KEYS
```

Run from `backend` under the verified worker identity. Expect
`SUCCEEDED / postcondition_verified` for the exact job. On AYESHA-PC-290,
confirm the fixture resolves to loopback using
`[Net.Dns]::GetHostAddresses('your-approved-name.test')`.

Before expiry, authorize one reversal as an administrator using the private
dashboard's browser console.

```javascript
const action = prompt("Original verified sinkhole action UUID");
const job = prompt("Original verified SSH job UUID");
const reason = prompt("Administrator reason");
if (![action, job].every(id => /^[\da-f-]{36}$/i.test(id ?? "")) || !reason?.trim()) throw new Error("Missing reversal input");
const response = await fetch("/api/v1/response/ssh/actions/" + action + "/jobs/" + job + "/reverse-domain", {
  method: "POST", credentials: "same-origin",
  headers: {"Content-Type": "application/json"}, body: JSON.stringify({reason})
});
console.log(response.status, await response.json());
```

Run the same worker command once for the returned reversal action UUID.
Check `SUCCEEDED / postcondition_verified` and that the fixture no longer
resolves to loopback. Reversal comments out only the two owned entries.
The inert comments and protected job records remain as evidence.

The same per-action Windows scheduler mechanism used by the IP pair restores
owned rows after expiry. A partial append stays inert and is preserved.
Conflicting edits can leave a job `UNKNOWN`. Preserve the file, task, and
records for administrator review. The private quiescence review requires
the owned mappings to be inactive and the endpoint writer lock to be free.

## Recover an existing UNKNOWN sinkhole

For the acceptance failure on `intelsoc-acceptance.test`, use action
`dc621ea4-05b5-4893-91f7-4b3b5ce3fa60` and job
`e829c35d-c966-4bd1-8684-a28996591ce7`. Preserve the installed expiry
script, task, and record. Let the registered task run through the original
expiry. On the endpoint, the following read-only check inspects the task
and counts remaining active rows for that owner.

```powershell
$owner = ([guid]'dc621ea4-05b5-4893-91f7-4b3b5ce3fa60').ToString('N')
$task = "IntelSOC-SSH-IP-$owner"
Get-ScheduledTaskInfo -TaskName $task -TaskPath '\' | Select-Object LastRunTime,LastTaskResult
$hostsFile = Join-Path ([Environment]::SystemDirectory) 'drivers\etc\hosts'
$pattern = '^(127\.0\.0\.1|::1) intelsoc-acceptance\.test # IntelSOC SSH:' + $owner + '$'
$active = @(Get-Content -LiteralPath $hostsFile | Where-Object { $_ -cmatch $pattern })
[pscustomobject]@{OwnedActiveRows=$active.Count}
```

Only request quiescence review after the scheduler has run and
`OwnedActiveRows=0`. Reload the updated Python source in the isolated
backend so the review uses the updated observer. Preserve the installed
endpoint script. In the isolated private dashboard tab, use a current
administrator session and the following browser console block.

```javascript
const action = "dc621ea4-05b5-4893-91f7-4b3b5ce3fa60";
const job = "e829c35d-c966-4bd1-8684-a28996591ce7";
const reason = prompt("Review reason after independently checking expiry");
if (!reason?.trim()) throw new Error("Review reason required");
const response = await fetch("/api/v1/response/ssh/actions/" + action + "/jobs/" + job + "/quiescence-review", {
  method: "POST", credentials: "same-origin",
  headers: {"Content-Type": "application/json"}, body: JSON.stringify({reason})
});
console.log(response.status, await response.json());
```

Expect HTTP 200 with `state: "UNKNOWN"` and a populated `reconciled_at`.
The review takes its own pinned readback and leaves the historical outcome
UNKNOWN. If it fails, preserve the barrier and retrieve the sanitized
`SSH domain observation job=… reason=…` line from the isolated backend.

Use the updated Python source in the worker. Retest with a fresh request
and separate approval using the same
one-shot command. Capture the worker's diagnostic line if the result is
uncertain. Never rerun the original job.

## Recover the second UNKNOWN where the endpoint record is absent

For action `33d30a69-ba55-456c-a494-0ba2e0161c5e` and job
`62e9cbda-e687-4db4-b639-5f0bb8a7486b`, reload the updated Python source
in the isolated API. Keep the installed scripts and former expiry artifacts.
Use the administrator browser-console review above with these exact two
UUIDs and a reason that records the missing endpoint record and the local
read-only evidence. Wait until the original claim window has elapsed.

For a primary sinkhole only, the authorized review now accepts absence of
the record when the pinned endpoint also holds the writer lock, reads no
rows owned by this action, finds no corresponding expiry task, and can
positively distinguish a missing file from an inaccessible one. This path
does not establish the historical outcome. The API must return HTTP 200,
`state: "UNKNOWN"`, and a populated `reconciled_at` before submitting a
fresh request. If it returns 409, preserve the job and inspect the isolated
backend's sanitized observation reason. Older inactive comments belong to
their original action and may remain.

Retest using the updated one-shot worker and a separately approved action,
never by replaying either UNKNOWN job. Record any
`SSH mitigation execution job=… reason=…` line. The executor still has
the original claim deadline. The same bounded diagnostics apply to both IP
actions without changing their installed runner.
