# Response SSH connectivity probe

Run this procedure from Pareezyy against an explicitly authorized Windows
endpoint. The probe runs one fixed PowerShell identity query. It uses the
same native OpenSSH client and SSH agent as the local operator. No API route,
action worker, mitigation handler or endpoint service is registered.

## 1. Obtain the independently pinned host public key

On the Windows endpoint, read only the native server's public Ed25519 key.

```powershell
Get-Content -LiteralPath (Join-Path $env:ProgramData 'ssh\ssh_host_ed25519_key.pub')
```

Transfer the public key file to an operator-controlled location on Pareezyy.
Check the fingerprint out of band. The fingerprint printed by `ssh-keygen`
must match the previously verified fingerprint, including capitalization.

```powershell
$hostKey = Read-Host 'Absolute path to the verified endpoint host public key'
& (Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe') -lf $hostKey -E sha256
```

## 2. Use the protected client key

In the same Windows operator session on Pareezyy, use the existing running
`ssh-agent` and the dedicated passphrase-protected identity. The path here is
the private identity location chosen during operator provisioning. The
transport takes only the corresponding public companion file.

```powershell
$identity = Read-Host 'Absolute path to the dedicated private key'
if ((Get-Service ssh-agent -ErrorAction Stop).Status -ne 'Running') {
    throw 'The approved local SSH agent is not running'
}
if (-not (Test-Path -LiteralPath "$identity.pub" -PathType Leaf)) {
    throw 'The public companion key is missing'
}
& (Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-add.exe') $identity
if ($LASTEXITCODE -ne 0) { throw 'The SSH agent did not accept the identity' }
```

Enter the passphrase at the native prompt. SSH agent access follows the
local user account. The private key and passphrase stay out of the transport,
temporary files, command payload and application logs. Use `ssh-add -d` with
the same identity after the probe if you loaded it exclusively for this test.

## 3. Probe the current endpoint address

On Pareezyy, from the IntelSOC repository root in the same PowerShell session:

```powershell
$endpoint = Read-Host 'Current authorized endpoint DNS name or LAN IP'
$machine = Read-Host 'Expected Windows computer name'
$account = Read-Host 'Dedicated local SSH username'
$pin = Read-Host 'Independently verified SHA256 host fingerprint'
Push-Location .\backend
try {
    & .\.venv\Scripts\python.exe -B -m app.response.ssh_transport `
        --host $endpoint --port 22 --username $account --expected-hostname $machine `
        --host-public-key $hostKey --host-fingerprint $pin --identity-public-key "$identity.pub" `
        --connect-timeout 5 --probe-timeout 15
    $probeExit = $LASTEXITCODE
} finally {
    Pop-Location
}
"Probe process exit: $probeExit"
```

The default five-second OpenSSH connect timeout covers connection and
initial SSH handshake. The 15-second wall-clock probe limit covers the whole
session, including authentication and the identity command. The transport
terminates the local SSH process on timeout or excess output. Authentication
uses just the selected public identity with strict Ed25519 host-key checking,
no password fallback and no agent or port forwarding.

Acceptance requires process exit `0`, status `verified`, remote exit `0`,
and the expected computer name and dedicated local account. The identity
record includes the account SID and effective administrator flag.
`host_key_rejected` calls for an independent host-key check before any
retry. `authentication_failed` calls for checking the selected public identity
and its availability in the local SSH agent. Other failures report a bounded
status and, when available, the OpenSSH process exit code. Exit `255` denotes
an SSH failure for this probe. The command never prints raw SSH diagnostics.
