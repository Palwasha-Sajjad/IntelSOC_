# SSH response foundation acceptance

Use a disposable PostgreSQL database and a registered Windows device that the
operator is authorized to probe. Batch 02 adds a configuration route and a
read-only worker command. The shipped worker has an empty action registry.
The existing Windows agent can keep running.

## Apply the migration

From the repository root on Pareezyy, use the verified acceptance database
and its approved connection credentials. Apply migration 024 once after
001–023. Use the normal restricted PostgreSQL credential mechanism for
`psql` in this terminal.

```powershell
if ($env:POSTGRES_HOST -ne '127.0.0.1' -or
    $env:POSTGRES_PORT -ne '25433' -or
    $env:POSTGRES_DB -ne 'intelsoc_response_acceptance' -or
    -not $env:POSTGRES_USER) {
    throw 'Expected the approved loopback acceptance database on port 25433'
}
& psql.exe -X -w -v ON_ERROR_STOP=1 -h $env:POSTGRES_HOST -p $env:POSTGRES_PORT `
    -U $env:POSTGRES_USER -d $env:POSTGRES_DB -1 `
    -f .\backend\migrations\024_create_response_ssh_foundation.sql
if ($LASTEXITCODE -ne 0) { throw 'Migration 024 failed' }
```

The migration creates `response_ssh_devices` and `response_ssh_jobs`. Apply it
before starting the updated acceptance application and dispatch services.
Update every legacy dispatcher that shares this database before enabling
SSH assignments so each issuer honors the same transport exclusion.

## Configure the registered Windows device

Use the independently verified host public key and fingerprint from the
[Batch 01 procedure](RESPONSE_SSH_CONNECTIVITY.md). Remove the optional
key comment from the payload, keeping the first two space-separated fields.
Confirm the local account SID at the endpoint with
`(Get-LocalUser -Name 'intelsoc-ssh').SID.Value`. Match the registered
device UUID to the authorized Windows machine before saving the configuration.

From the private dashboard origin, using an existing administrator session,
send `PUT /api/v1/response/ssh/devices/{device_id}`. For a browser session,
run the following in the developer console for the private dashboard tab.
Replace the prompts with public configuration values only. The browser
supplies the existing session cookie and same-origin request headers.

```javascript
const device = prompt("Registered Windows device UUID");
const config = {
  expected_revision: 0,
  host: prompt("Current authorized endpoint DNS name or LAN address"),
  port: 22,
  username: "intelsoc-ssh",
  expected_hostname: prompt("Verified Windows computer name"),
  expected_sid: prompt("Independently confirmed local account SID"),
  host_public_key: prompt("Verified ssh-ed25519 host public key, without its comment"),
  host_fingerprint: prompt("Independently verified SHA256 host fingerprint"),
  identity_ref: "windows-acceptance",
  enabled: false
};
if (!device || Object.values(config).some(value => value === null || value === "")) {
  throw new Error("Missing public configuration");
}
const result = await fetch("/api/v1/response/ssh/devices/" + encodeURIComponent(device), {
  method: "PUT", credentials: "same-origin",
  headers: {"Content-Type": "application/json"},
  body: JSON.stringify(config)
});
console.log(result.status, await result.json());
```

Expect HTTP 200 with the registered UUID, revision `1` and `enabled: false`.
For address changes, send the complete configuration using the last returned
revision. Change the address and retain the independently verified host key,
fingerprint and account SID. A stale revision returns 409. A pending assignment
is bound to its configuration revision.

## Probe from the intended worker account

On Pareezyy, use the intended worker's local Windows account and SSH agent
context. Load the dedicated encrypted key using the native `ssh-add.exe`
prompt from Batch 01. Place only its public companion in a worker-readable,
administrator-managed directory as `windows-acceptance.pub`; restrict writes
to the deployment administrator. Supply the existing disposable
`POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER` and
`POSTGRES_PASSWORD` settings through the worker's approved configuration.
The worker rejects conflicting libpq environment overrides.

```powershell
$device = Read-Host 'Registered Windows device UUID'
$publicKeys = Read-Host 'Absolute path to the managed public-key directory'
if ($env:POSTGRES_HOST -ne '127.0.0.1' -or
    $env:POSTGRES_PORT -ne '25433' -or
    $env:POSTGRES_DB -ne 'intelsoc_response_acceptance') {
    throw 'Expected the approved loopback acceptance database on port 25433'
}
if (-not (Test-Path -LiteralPath (Join-Path $publicKeys 'windows-acceptance.pub') -PathType Leaf)) {
    throw 'Worker public identity is missing'
}
Push-Location .\backend
try {
    & .\.venv\Scripts\python.exe -B -m app.workers.response_ssh_worker `
        --probe-device $device --public-keys $publicKeys
    if ($LASTEXITCODE -ne 0) { throw 'Worker-context SSH probe failed' }
} finally {
    Pop-Location
}
```

Expect exit 0, `verified`, SSH exit code 0, the expected computer name,
local account and SID, and `administrator: true`. This proves the worker
account could access the selected identity in its current agent context and
authenticate to the pinned host. The read-only probe produces no execution
job. An interactive login under a different local account cannot establish
worker service acceptance.

## Execution boundary

Trusted application code may assign an existing approved, queued action
through `SSHResponseWorker.enqueue` once it has an action-specific executor
and independent verifier. There is no network-facing assignment or remote
command route. Reversals and host isolation require additional safeguards.
SSH claims and audit records commit before execution. Interrupted claims or
missing evidence become UNKNOWN and block further work on the device.
Configuration updates, restarts and legacy dispatch do not clear that barrier.

The worker supplies a conservative monotonic deadline and rejects late
completion. Native callbacks must enforce their own subprocess timeouts and
the pinned host and account identity in the actual execution session. Add
the action-specific native callbacks, independent verifier and supervisor
composition before operator-authorized native acceptance.
