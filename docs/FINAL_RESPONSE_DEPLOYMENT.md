# IntelSOC Response Engine operator handover

Use this procedure on authorized disposable hosts. The accepted main Windows and Linux installations stay heartbeat-only. Preserve their credentials, trust, journals and service configuration. A disposable host needs its own authorized identity, current credential and protected journal. An unresolved host does not become eligible by changing its identity or moving its journal.

## 1. Prepare Pareezyy

1. Use the integration branch containing this runbook. Run `git log -1 --format="%H %s" -- docs/FINAL_RESPONSE_DEPLOYMENT.md` to identify the handover revision. Its implementation baseline is `6c45ad2b0c3f28782d85b5d8a4f331779e2c77cd`.
2. With the existing configuration, start main PostgreSQL on host port 5433, Redis on 6380, FastAPI on 8000, then the private dashboard on 8443. Confirm the established migrations through 023 on the intended database using the existing migration records. Use the existing endpoint gateway and leave ingest routing untouched. Privileged operator APIs belong only on the private dashboard.
3. Start the existing worker with the protected main database configuration per [RESPONSE_WORKER.md](RESPONSE_WORKER.md). The worker processes approval, deadlines and leases. Its presence does not establish progress. Compare new lifecycle events with the worker's existing sanitized cycle logs. Its credential stays server-side.
4. Keep the main signing identity separate from the lab identity. Provision only independently verified public trust on the disposable endpoint. Native acceptance additionally requires trusted dispatch and acknowledgement signing, authenticated timing, and an independent verifier keyed to that acceptance endpoint. The heartbeat service starts without enabling any of these execution routes.
5. Run the monitoring command below and record a read-only baseline. Expect automatic response false and no new execution attempts during disabled acceptance.

From the repository root on Pareezyy, run the monitor in PowerShell under the approved read-only database role. Enter any password only through the existing protected libpq mechanism or psql's password prompt.

```powershell
& .\deployment\response\monitor-main.ps1 -Database intelsoc -DbUser (Read-Host 'Approved PostgreSQL read-only role')
```

Use the registered main database name if it differs. The script targets `127.0.0.1:5433` and reports both expected main device UUIDs. It uses a read-only repeatable-read transaction, displays bounded recent records and omits credential material, payloads and raw metadata. Its heartbeat status is a diagnostic derived from the registered device, current heartbeat credential and age. The most recent `SUCCEEDED / postcondition_verified` attempt is persisted execution verification, separate from a historical adjudication. `GET /api/v1/health` confirms FastAPI only. Redis PING and PostgreSQL are checked separately. If Redis requires authentication, use the established protected Redis client configuration. Do not put a password on the command line.

## 2. Verify the acceptance packages

The supplemental packages are in `dist/response-final-acceptance/`. Transfer the matching ZIP and the repository's trusted `deployment/response/verify-final-acceptance.py`. Get the expected archive hash from the build report or the outer `SHA256SUMS` via an independent trusted channel. Verify prior to extraction. A manifest carried inside an unverified ZIP does not establish its integrity.

```powershell
Set-Location .\dist\response-final-acceptance
Get-Content .\SHA256SUMS
$expected = Read-Host 'Independently verified Windows archive SHA-256'
& 'C:\Program Files\Python312\python.exe' -I -B ..\..\deployment\response\verify-final-acceptance.py .\intelsoc-response-windows-final-acceptance.zip $expected
if ($LASTEXITCODE -ne 0) { throw 'Stop. Package verification failed.' }
```

```bash
read -r -p 'Independently verified Linux archive SHA-256: ' expected
python3.12 -I -B ./verify-final-acceptance.py ./intelsoc-response-linux-final-acceptance.zip "$expected"
```

Use a fresh administrator-controlled release directory and reject files with hash failures or pre-existing destinations. The packages contain isolated launchers, managed and native endpoint source, observers and collectors, protected IPC and storage, recovery and ledger code, a Linux unit where applicable, dependency pins, the journal settings template, internal manifest and deployment instructions. Supply the previously verified dependency set separately. Keep all credential, trust and journal files outside the archive.

The supplemental Linux archive also includes the existing `launch-managed-linux.py` and the separate scan agent and observer service templates as optional acceptance sources. Their presence does not register, start or authorize either service. They are not the default common service and must not be installed on an accepted main-system identity. The isolated scan composition and all authorization, independent evidence, journal and recovery prerequisites in the deployment README still apply. Rebuild into a fresh output directory and verify new archive hashes; previously verified archives remain unchanged.

## 3. Install and verify disabled startup

Use the included [Common Response Agent acceptance procedure](COMMON_RESPONSE_AGENT_ACCEPTANCE.md) for the exact SCM registration block and Linux installation commands. Substitute the **verified supplemental ZIP** at the extraction step. Use the actual authorized lab identity and protected configuration belonging to that identity. Never overwrite an enrolled device's protected files.

- **Windows**. Register with the existing non-administrator service account and the real supported CPython 3.12 path. Use the `-I -S -B` base-interpreter launch and the protected `dependencies` directory, which the operator populates from the approved local dependency set. Use the SCM `Environment` MultiString with explicit iteration. Retain the same SID for credential access. Use the existing journal path and instance and verify read access under that identity. Start manually first. After stop and restart acceptance, set the disposable service to Automatic only when reboot testing is authorized.
- **Linux**. Use the existing dedicated account, protected Python environment and root-owned application/configuration paths. The shipped systemd unit reads the existing `heartbeat.conf` and `managed-journal.conf`, requires the original journal path and pinned instance, and runs with no Linux capabilities. Verify the unit with `systemd-analyze verify`. Enable automatic startup only on the intended disposable host. Preserve systemd and Fluent Bit units unrelated to the test.
- **Both**. The protected values include the correct HTTPS URL, device UUID, approved CA and signing manifest with independently confirmed pins. Verify that configuration validation reports polling and native execution disabled. Expect authenticated heartbeats with empty capabilities. No native peer services are started by these entrypoints. Stop, wait beyond one configured heartbeat interval and confirm heartbeat stops advancing. Start, restart, then perform an approved reboot and verify the same credential, same protected journal instance, advancing heartbeats, empty capabilities and zero new attempts. On access errors, inspect as the existing service identity. Leave ACLs and ownership intact until an authorized correction is established.

```powershell
Get-Service IntelSOC-ResponseAgent,IntelSOC-ResponseHeartbeat,IntelSOC-FluentBit |
  Select-Object Name,Status,StartType
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; StartTime=(Get-Date).AddHours(-1)} -MaxEvents 20 |
  Select-Object TimeCreated,Id,LevelDisplayName
```

```bash
systemctl show intelsoc-response-agent.service -p User -p UnitFileState -p ActiveState -p SubState -p MainPID
journalctl -u intelsoc-response-agent.service --since '1 hour ago' -n 30 --no-pager
```

Review logs locally. Share only sanitized stage, error code, UTC time and public record identifiers.

## 4. Native acceptance gates

Each row requires an eligible disposable endpoint, separate explicit approval, the exact signed action and attempt, intact journal and protected actuator ledger, supported lease budget, ready independent observer, and credible backend verification. Reversals additionally require a current administrator and independently verified ownership of the exact original mitigation. Keep automatic response off. No row below is enabled by the supplemental packages. Record each operating system separately.

| Action | Windows and Linux implementation and fixture | Required independent outcome and safe recovery |
|---|---|---|
| block_ip | Protected Windows Firewall / Linux nftables rule code. Use one dedicated test-peer address with independently reachable management and recovery peers. | Observe exact owned active rule plus a correlated test-flow drop, with management intact. Verify one owned unblock or expiry restoration. A timeout is insufficient. |
| unblock_ip | Exact owner removal on both systems. Use the preceding accepted block on that endpoint. | Verify only the owned rule disappeared and the controlled peer can communicate again. Keep unrelated rules and management connectivity intact. |
| kill_process | Exact PID, image and start identity handlers for both. Start one disposable inert process under the approved target identity. | Independently observe that instance's exit and reject PID reuse or mismatched image. No reversal. Preserve unrelated processes. |
| lock_user | Windows disposable local-account and Linux disposable local-account handlers with account collectors. Avoid service, administrator and recovery identities. | Verify exact identity, account generation, changed lock state and unaffected control account. Preserve tested recovery access and restore only the owned restriction. |
| unlock_user | Exact original-generation restoration for both. Use the preceding accepted lock. | Verify the exact account is restored without changing unrelated credentials or restrictions. Reject replacement accounts and ambiguous audit generation, including across reboot. |
| isolate_host | Native ownership-scoped interface rules and persistent recovery code on both. Use a disposable host with three separate data, management and recovery paths. | Validate routing and positive IPv4/IPv6 delivery before isolation. During isolation require positive owned drops in both directions for both families plus successful management and recovery probes. Verify restoration on expiry, path loss and restart. Backend isolation stays gated. |
| unisolate_host | Owned-rule removal and watchdog restoration code on both. Use the prior authorized owned isolation. | Independently verify rule removal and bidirectional IPv4/IPv6 delivery, management and recovery. Preserve unrelated firewall rules. Backend reversal stays gated. |
| sinkhole_domain | Protected exact-name native handlers and resolver-state observer for both. Use an authorized harmless name under a dedicated test suffix and an untouched control name. | Verify the intended resolver returns the configured sinkhole and the control still resolves. Verify exact ownership and recovery through restoration. |
| unsinkhole_domain | Owned domain restoration on both. Use the preceding accepted domain change. | Verify prior resolution and the control name. Preserve unrelated names and reject conflicting mapping changes. |
| scan_endpoint | Linux ClamAV protected-file history includes an independently verified lab success. Windows Defender has an unresolved historical attempt with invocation evidence and missing completion evidence. | Use a protected harmless fixture and nonremediating scan. Require independent scanner completion bound to signed attempt, original fixture digest, scanner findings and unchanged fixture. No reversal. Preserve UNKNOWN and quiescence requirements. |

An independently verified primary outcome is expected to persist `SUCCEEDED / postcondition_verified`; accept a reversal only after independent verified restoration and terminal backend and journal records. If observation is ambiguous, preserve the resulting unresolved history. No dashboards or operator reviews can promote ambiguous evidence into verified completion.

## 5. Activation blockers and recovery

The new witness producer signs only a fresh, challenge-correlated batch supplied by an independent trusted collector. A native per-platform collector proving positive peer delivery and exact owned-drop attribution, with protected key loading and authenticated transport under its own identity, is still required. Do not promote capture absence into drop evidence. The existing default managed services compose heartbeat and journal inspection. Privileged actuator, observer and recovery services still need protected per-host identities, keys, authenticated IPC, storage, timing and service supervision verified under native SCM/systemd. Observe effective Windows ACLs and Linux ownership/modes, exact key and journal pins, executor and observer readiness and watchdog coverage through reboot before enabling a disposable capability. For Linux account evidence, validate protected audit generation across restart or fail closed. For domain evidence, validate the controlled resolver and independent control query on the disposable OS.

A worker can mark expired dispatched work `UNKNOWN`. Do not retry the action, clear a claim marker, reset a journal or replace an affected identity. Gather protected attempt-scoped quiescence and evidence, use existing administrator-authorized reconciliation where supported, and keep the old outcome visible. Use confirmation-only recovery for an independently verified result already committed by the backend. For an active reversible mitigation, preserve independent recovery access and the persistent watchdog, then use the separately authorized reversal or approved out-of-band restoration procedure. Record the actual state in audit. Missing witness, incompatible signing pin, unavailable independent observer, stale or ambiguous timing, ambiguous ownership or unresolved work all block native activation.
