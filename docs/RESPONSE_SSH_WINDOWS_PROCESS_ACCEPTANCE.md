# Windows SSH process acceptance on AYESHA-PC-290

Use the authorized physical PC **AYESHA-PC-290**, its independent local
console, and the registered device UUID from the verified Batch 02
`intelsoc-ssh` configuration. Use the isolated acceptance backend and
database. The loopback process is the disposable target. Its path and
hash are gates for this one-shot acceptance profile. The shared SSH
transport, approval, and job contracts work independently of this fixture.
Keep automatic response disabled.

## 1. Stage one fixture on AYESHA-PC-290

Use elevated Windows PowerShell 5.1 at the PC's local console. The fixture is a copy
of Windows ping, which runs until terminated. It targets loopback only. The
commands require a fresh fixture directory and preserve every existing claim.

```powershell
$ErrorActionPreference = 'Stop'
if ([Environment]::MachineName -ine 'AYESHA-PC-290') { throw 'Expected AYESHA-PC-290' }
if ([Environment]::SystemDirectory -ine 'C:\Windows\System32' -or -not [Environment]::Is64BitProcess) {
    throw 'Use the standard 64-bit Windows PowerShell installation'
}
$root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'IntelSOC-SSH-Acceptance'
if (Test-Path -LiteralPath $root) { throw 'Fixture directory already exists; preserve it and review its state' }
$protected = [Security.AccessControl.DirectorySecurity]::new()
$protected.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
[IO.DirectoryInfo]::new($root).Create($protected)
[IO.DirectoryInfo]::new((Join-Path $root 'claims')).Create($protected)
$fixture = Join-Path $root 'fixture.exe'
Copy-Item -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'ping.exe') -Destination $fixture
$fileAcl = [Security.AccessControl.FileSecurity]::new()
$fileAcl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
Set-Acl -LiteralPath $fixture -AclObject $fileAcl
$test = Start-Process -FilePath $fixture -ArgumentList '-t','127.0.0.1' -WindowStyle Hidden -PassThru
$live = Get-Process -Id $test.Id
$fixtureStarted = $live.StartTime.ToUniversalTime()
[pscustomobject]@{
    pid        = $live.Id
    executable = $fixture
    started_at = $fixtureStarted.ToString("yyyy-MM-ddTHH:mm:ss.ffffff'Z'")
    sha256     = (Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
} | ConvertTo-Json -Compress
```

Record the public fixture values. Keep this PowerShell window open for the
post-action check and leave the fixture running until the one-shot action
is ready. Use the PC's current address in the existing Batch 02 configuration
and retain the verified host-key pin and account SID.

## 2. Prepare the isolated server on Pareezyy

Use the existing isolated PostgreSQL database from the
[Batch 02 runbook](RESPONSE_SSH_FOUNDATION.md). Migrations 024 and 025
are already applied for this acceptance run.

```powershell
$ErrorActionPreference = 'Stop'
if ($env:POSTGRES_HOST -ne '127.0.0.1' -or $env:POSTGRES_PORT -ne '25433' -or
    $env:POSTGRES_DB -ne 'intelsoc_response_acceptance' -or -not $env:POSTGRES_USER) {
    throw 'Expected the isolated acceptance database'
}
$env:INTELSOC_SSH_DISPOSABLE_DEVICE = ([guid](Read-Host 'Registered acceptance UUID for AYESHA-PC-290')).ToString()
$env:INTELSOC_SSH_PROCESS_FIXTURE = Read-Host 'Exact fixture executable path'
$env:INTELSOC_SSH_PROCESS_FIXTURE_SHA256 = Read-Host 'Lowercase fixture SHA-256'
$env:INTELSOC_SSH_WINDOWS_PUBLIC_KEYS = Read-Host 'Absolute path to the worker public-key directory'
```

Launch the private acceptance backend and operator session using these
settings. Use updated backend code for every dispatch process attached to the
same database. The existing legacy worker can queue approved actions. The
test device requires the Batch 02 SSH configuration with `enabled: true`
and no unresolved work blocking execution. Keep legacy command delivery
disabled for this device in the acceptance environment. The installed
legacy agent and its services stay as configured.

## 3. Request, approve and run one action

On the private operator dashboard, create one manual `kill_process` request
using the recorded `pid`, `started_at`, and `executable`. Have a separate
administrator approve it and wait for `QUEUED`. Use a deadline with sufficient
time remaining within the existing authorization policy. The CLI has no
batch-execution option.

From the private dashboard tab's browser console, after checking the action
and device, run this administrator-only assignment:

```javascript
const actionId = prompt("Approved disposable Windows process action UUID");
if (!/^[\da-f-]{36}$/i.test(actionId ?? "")) throw new Error("Action UUID required");
const response = await fetch("/api/v1/response/ssh/actions/" + actionId + "/assign", {
  method: "POST", credentials: "same-origin"
});
console.log(response.status, await response.json());
```

Expect HTTP 200 with the action UUID, AYESHA-PC-290's acceptance device UUID,
new job UUID and `QUEUED`. On Pareezyy, use the verified worker account and
existing SSH agent identity. Run once from the same acceptance configuration:

```powershell
$action = [guid](Read-Host 'Approved and assigned disposable action UUID')
Push-Location .\backend
try {
    & .\.venv\Scripts\python.exe -B -m app.workers.response_ssh_worker `
        --process-disposable-action $action --public-keys $env:INTELSOC_SSH_WINDOWS_PUBLIC_KEYS
    $result = $LASTEXITCODE
} finally {
    Pop-Location
}
"WorkerExit=$result"
```

Accept only exit 0 and `SUCCEEDED / postcondition_verified` for the assigned
job. Confirm the exact process instance is absent and the claim marker
remains by running this read-only check in the original AYESHA-PC-290
PowerShell window.

```powershell
$job = [guid](Read-Host 'Assigned SSH job UUID')
$current = Get-Process -Id $test.Id -ErrorAction SilentlyContinue
[pscustomobject]@{
    OriginalProcessAbsent = ($null -eq $current -or $current.StartTime.ToUniversalTime() -ne $fixtureStarted)
    ClaimPresent = Test-Path -LiteralPath (Join-Path $root "claims\$($job.ToString('N')).claim") -PathType Leaf
}
```

Expect both values to be `True`. Review the existing action audit for
`ssh_execution_queued`, `ssh_execution_claimed` and
`ssh_execution_postcondition_verified`. The execution session uses a native
handle tied to the approved PID, start time and image path. A separate
pinned session reads the process and the unlocked marker. Both sessions
trust Windows and the pinned administrator account on AYESHA-PC-290.

## 4. Handle an uncertain execution

Preserve the process, claim marker and SSH job. A readback failure, remote
disconnect or deadline expiry can yield `UNKNOWN`. Do not run the command
again. Once the claim window has elapsed, use a private administrator
session to request a quiescence review. The acceptance backend must run
under a context able to use the existing worker SSH identity for this read.

```javascript
const actionId = prompt("Original UNKNOWN action UUID");
const jobId = prompt("Original UNKNOWN SSH job UUID");
const reason = prompt("Administrative review reason");
if (![actionId, jobId].every(id => /^[\da-f-]{36}$/i.test(id ?? "")) || !reason?.trim()) {
  throw new Error("Original action, job and review reason required");
}
const response = await fetch("/api/v1/response/ssh/actions/" + actionId + "/jobs/" + jobId + "/quiescence-review", {
  method: "POST", credentials: "same-origin",
  headers: {"Content-Type": "application/json"},
  body: JSON.stringify({reason})
});
console.log(response.status, await response.json());
```

HTTP 200 with `UNKNOWN` and a populated `reconciled_at` means an independent
read proved that the exact process instance is absent and the protected
one-use marker is present and unlocked. The original outcome and audit
history remain UNKNOWN. Missing or contested evidence leaves the device
barrier in place. Keep the configuration and protected storage intact during
review. Future work requires a distinct request and approval.
