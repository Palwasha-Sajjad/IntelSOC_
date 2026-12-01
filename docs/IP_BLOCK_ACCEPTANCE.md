# Managed IP response acceptance

The cumulative endpoint bundles start with the existing heartbeat launchers.
They carry the IP implementation and its shared protocols for integration.
The bundled entrypoints advertise no native capabilities. Use the existing
protected enrollment, signed trust, and credential storage for each disposable
host. Leave the operational gateways, telemetry, and automatic response alone.

## Execution-disabled service lifecycle

1. Verify the outer archive SHA-256 and the files listed in its SHA-256 manifest.
   Stage the release under an administrator-controlled local path. Use the
   compatible Python interpreter and existing verified endpoint dependencies.
   Supply local CA and signing pins through the existing protected configuration.
2. On Windows, register the bundled `launch-windows.py --windows-service`
   with the real CPython executable and `-I -S -B` under the dedicated standard
   account. Use Manual startup. Through SCM, start, stop, and restart the service.
   Verify that it reuses the protected vault entry, an ordinary user cannot
   modify its files or service configuration, and the backend sees only
   authenticated capability-free heartbeats.
3. On Linux, use the bundled `intelsoc-response-heartbeat.service` and the
   existing root-owned configuration and interpreter. On the disposable host
   run `systemd-analyze verify` on the installed unit, then start, stop, and
   restart it with systemd. Check the dedicated UID, read-only sandbox, existing
   credential, and absence of polling or advertised native capabilities.
4. Repeat the platform lifecycle after reboot. Confirm no duplicates, no action
   attempts, and an unaffected telemetry service. Verify that credential
   rejection suspends heartbeat activity.

On the Windows disposable host, compare the outer archive digest with the
independently supplied value before extraction. Verify its files from the
root of the extracted release.

```powershell
Get-FileHash -Algorithm SHA256 "$env:USERPROFILE\Downloads\intelsoc-response-windows-disabled.zip"
$ErrorActionPreference = 'Stop'
foreach ($line in Get-Content -LiteralPath .\SHA256SUMS) {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw 'Invalid manifest entry' }
    $expected, $file = $Matches[1], $Matches[2]
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $expected) { throw "Digest mismatch for $file" }
}
```

Once the isolated Windows service points to the validated release, check
its account and binary path and exercise SCM without changing its identity.

```powershell
sc.exe qc IntelSOC-ResponseHeartbeat
Start-Service -Name IntelSOC-ResponseHeartbeat
Get-Service -Name IntelSOC-ResponseHeartbeat
Stop-Service -Name IntelSOC-ResponseHeartbeat
Get-Service -Name IntelSOC-ResponseHeartbeat
Start-Service -Name IntelSOC-ResponseHeartbeat
Restart-Service -Name IntelSOC-ResponseHeartbeat
Get-Service -Name IntelSOC-ResponseHeartbeat
```

On the Linux disposable host, compare the outer digest before extraction.
From the extracted release, check the file manifest. Once its isolated
heartbeat unit points to the validated release, verify and exercise it.

```bash
sha256sum "$HOME/Downloads/intelsoc-response-linux-disabled.zip"
sha256sum --check SHA256SUMS
sudo systemd-analyze verify /etc/systemd/system/intelsoc-response-heartbeat.service
sudo systemctl start intelsoc-response-heartbeat.service
systemctl show intelsoc-response-heartbeat.service -p User -p ActiveState -p MainPID
sudo systemctl stop intelsoc-response-heartbeat.service
systemctl show intelsoc-response-heartbeat.service -p ActiveState -p MainPID
sudo systemctl start intelsoc-response-heartbeat.service
sudo systemctl restart intelsoc-response-heartbeat.service
systemctl show intelsoc-response-heartbeat.service -p User -p ActiveState -p MainPID
```

## Privileged IP acceptance gate

Before enabling either IP action, wire the managed runtime to the protected
actuator and independent observer using authenticated local IPC. Provision the
native ledger separately from the enrolled agent's journal. Demonstrate that
the enrolled service identity cannot modify that ledger, impersonate the
observer, change the executable, or read the observer signing key.

Install verified protected management ranges and confirm reachability before
any write. Configure a controlled packet provider that correlates packet
disposition in both directions and checks the management path independently.
A timeout, a stale readback, or a missing packet disposition cannot establish
success. Confirm the native inventory projection against the actual target OS,
including ambiguous matches, unsupported filter schemas and failed readbacks.

Obtain explicit approval for native changes. On each disposable platform,
submit and approve one exact disposable `block_ip` target from the dashboard.
Confirm the timed permit, durable actuator claim and expiry record, scoped
native rules, independent packet evidence and backend finalization. The
linked `unblock_ip` has an internal administrator-approved exchange. Dashboard
submission needs a protected binding to the original verified mitigation and
its endpoint ownership record before it can be included in live acceptance.
Confirm the linked reversal can remove only that mitigation. Compare
unrelated rules before and after and verify management reachability throughout.

Use a separately approved fixture to repeat with expiry across restart,
concurrent manual and timed removal, and a lost completion response. Confirm
that a lost response cannot reissue native work, expiry removes only the owned
rules, and material doubt leaves the outcome unresolved. Automatic response
remains disabled.

The unresolved Defender attempt requires records from its original Windows
host. Preserve the process-launch evidence and correlate any retained process
termination and Defender Operational outcome events with the original
attempt. Keep the attempt `UNKNOWN` unless that correlation establishes the
outcome independently.
