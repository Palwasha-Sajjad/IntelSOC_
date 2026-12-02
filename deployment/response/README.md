# Dedicated-identity response heartbeat pilot

Use this package only on approved disposable Windows and Linux lab hosts with
a separate lab gateway. It runs the existing authenticated heartbeat loop
with an empty capability list. Enrollment is a separate one-shot operator
action. The service has no journal path, does not open the journal, and does
not poll, acknowledge actions, report results, or perform endpoint actions.
The Fluent Bit telemetry kits have independent installation and service
lifecycles.

## Bundle and configuration

Build a release directory with the platform launcher from this folder, the empty
`app/__init__.py` and `app/response/__init__.py` package initializers, the
`app/endpoint_agent` package, and the shared `action_protocol.py`,
`agent_wire.py`, `agent_state.py` and `domain.py` modules under
`app/response`. Use the existing Python 3.11+ response-agent dependency set
documented in [Endpoint Response Agent](../../docs/ENDPOINT_RESPONSE_AGENT.md).
Keep both the release and its Python environment administrator-owned and
readable by the service identity. On Linux use `launch.py` with `-I -B`.
On Windows use `launch-windows.py` with the base interpreter and the isolated
flags below. Both use the release directory even when the working directory
differs.

Prepare the lab origin, registered device UUID, absolute local CA and
signing-manifest paths, manifest SHA-256 and independently obtained public-key
fingerprints using the existing `INTELSOC_RESPONSE_*` configuration. Keep
trusted files, their ancestors and supervisor configuration under administrator
control. Give the service identity read access. Use the existing default
validation before enrollment. Configure only non-secret values in the
supervisor. Supply the one-time token exclusively at the existing hidden
`--enroll` prompt. After an uncertain enrollment or credential rejection,
reconcile the server and local credential under existing provisioning
procedures before restarting. Service startup never enrolls or replaces a
credential.

## Windows

- Use a dedicated local standard account named `intelsoc-response`. Grant
  only the service logon right needed for the pilot and the approved means to
  provision its own vault interactively. Verify that its profile and Credential
  Manager vault are available under the SCM service logon. The SCM host checks
  the local account name and rejects an effective administrator token.
- Use a fixed local NTFS volume. For the example layout, put the release in
  `C:\Program Files\IntelSOC\ResponseHeartbeat`. Use the actual
  `python.exe` from an administrator-managed, machine-wide CPython installation.
  The path below assumes CPython 3.14. Before handoff, prepare the existing
  response-agent dependencies and their transitive dependencies in the
  release's `dependencies` directory. Use Windows wheels matching the
  interpreter's version and architecture. Protect the interpreter installation,
  the release (including `dependencies`), configuration, trust files and their parents from
  modification by the service account and other ordinary users. The bearer
  credential resides in the same user's Generic Credential vault. Omit
  `INTELSOC_RESPONSE_CREDENTIAL_DIR`. If a separate journal pilot is authorized
  later, apply inheritable NTFS permissions for the service account, SYSTEM
  and authorized administrators to its directory and files.
- On the disposable host, register a distinct own-process service named
  `IntelSOC-ResponseHeartbeat` with **Manual** startup and no recovery actions.
  Select the dedicated account in the administrator's service management
  interface. Provide its account password only through the protected Windows
  service configuration interface. The binary path for the example layout is

  ```text
  "C:\Program Files\Python314\python.exe" -I -S -B "C:\Program Files\IntelSOC\ResponseHeartbeat\launch-windows.py" --windows-service
  ```

  Register the real interpreter directly. Avoid venv launchers, shell wrappers
  and execution aliases. Isolation ignores Python environment variables and
  user import locations. Disabling site initialization prevents ambient
  site-packages and `.pth` processing. The launcher adds only the release
  and its adjacent `dependencies` directory. As a preflight, replace
  `--windows-service` with `--help` and check that the CLI loads from an
  unrelated working directory.

  Supply the non-secret variables through the administrator-controlled
  service-specific `Environment` value (REG_MULTI_SZ under that service's
  registry key, one `NAME=value` per entry). Use the same pinned configuration
  for interactive validation and enrollment under the dedicated account. Use
  the same interpreter and launcher without a mode for validation, or with
  `--enroll` for the hidden token prompt.
  Verify the service receives that environment and resolves the vault under
  the actual service logon before accepting the pilot. A console invocation
  of `--windows-service` fails before any heartbeat.
- Start and stop only the pilot service through SCM. A stop or system shutdown
  requests termination of the existing loop and allows a bounded in-flight
  heartbeat to finish. An authentication rejection ends service activity.
  Restart is a separate operator action. Use SCM status and lab gateway
  requests to verify service behavior.

## Linux

- Use the dedicated unprivileged `intelsoc-response` user and group. Place
  the release and environment under `/opt/intelsoc-response`. Keep
  `/etc/intelsoc-response/heartbeat.conf` administrator-owned. Put the
  non-secret configuration there, including
  `INTELSOC_RESPONSE_CREDENTIAL_DIR` set to the account's pre-created private
  directory, for example `/var/lib/intelsoc-response/credentials`.
- Use a trusted local filesystem. The credential directory is service-owned
  with mode `0700`. Records are service-owned with mode `0600` and trusted
  ancestors are neither group- nor world-writable. Run the one-shot
  enrollment separately under the same UID, with the same trusted
  configuration. The unit loads the existing credential through a read-only
  filesystem sandbox. The enrollment process runs outside that read-only
  unit so it can create the initial protected credential file.
- Install the separate `intelsoc-response-heartbeat.service` only on the
  approved VM. The unit has no enable target and uses `Restart=no`. Start,
  stop or restart it manually through systemd. SIGTERM wakes the heartbeat
  wait and allows a bounded in-flight request to finish. If later testing
  provisions a journal directory, apply the same `0700`/`0600` rules to it and
  its files, independently of the heartbeat unit.

## Managed server reconciliation pilot

`intelsoc-response-worker.service` supervises the existing backend worker
under a dedicated `intelsoc-response-worker` identity. It queues authorized
records and reconciles expired leases through the existing service. The unit
does not open an endpoint listener or load a signing key. It restarts after
unexpected failures and leaves configuration failures stopped for operator
review. Its restart behavior does not reissue an expired authorization.

Stage the backend application and `launch-worker.py` in the same protected
release directory, with the backend's existing dependency environment.
Provision the explicit database connection settings required by the [worker
configuration](../../docs/RESPONSE_WORKER.md) in the administrator-owned
environment file. Use a separate disposable database for initial service
acceptance and verify start, stop, restart and expired-lease behavior before
using a managed worker on a live response database.

## Managed Linux scan pilot

The separate `intelsoc-linux-scan-pilot.service` and
`intelsoc-linux-scan-observer.service` use the same protected launcher. The
agent runs under `intelsoc-response`; the local observation runs under
`intelsoc-scan-observer` and cannot access the agent's credential files.
Provision the existing pinned lab configuration for both roles. Keep the
observer's configuration free of credential values and writable only by
administrators. The agent uses its existing journal and does not change
the original independent ClamAV receipt or timing contracts.

Both services require isolated-host provisioning and native lifecycle
acceptance. Leave `INTELSOC_RESPONSE_MANAGED_SCAN_PILOT` unset for heartbeat
only. Polling remains limited to the configured approved pilot action.
The managed and existing heartbeat services must not run concurrently.

For a separately authorized clean Linux endpoint, set `INTELSOC_RESPONSE_PILOT_ORIGIN`
to the exact enrolled HTTPS origin and `INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID`
to the active credential UUID in the protected managed-scan configuration.
Both roles use the same device UUID, signing trust and approved action UUID.
Keep the legacy recovery grant unset for this mode. On a separate authorized disposable Linux host, the managed launcher also supports `observer-pin` under the dedicated observer identity, with the explicit origin and credential scope configured and the managed scan flag disabled. This mode performs the existing protected fixture preflight and initializes or reuses the observer-only key, reporting only its public pin and public key. It does not load the agent credential, start the listener or poll for an action. Never run this provisioning mode on an accepted main-system installation. Use the existing responder
environment, enrollment workflow and protected journal provisioning. The
Fluent Bit installers and their services are independent of this release.

For this disposable Linux mode, call `configure_disposable_linux_scan` from
`app.response.lab_scan_evidence` on the isolated backend before serving requests.
Use the disposable PostgreSQL connection factory and isolate the backend's
session, Redis, worker and gateway configuration from the main system. Supply the
exact action, device, active credential and approver UUIDs. Supply the signer,
its independently pinned `signing_key_id` and `authorization_trust`, and the
independent observer's `observer_key_id` and `observer_trust`. Never export either
private key to the enrolled agent. The historical pilot still uses
`configure_live_scan_pilot` with its existing signing pin and recovery rules.

Provision a protected `pilot-file` fixture at the existing pinned path and hash,
ClamAV and its protected signature database, a pinned private journal for the
disposable device, and the separate observer identity with its protected key
directory. Check the Linux clock against the isolated backend and verify that no
earlier work is unresolved. Start the queue worker on that same database. Use the
private dashboard to request one manual `scan_endpoint` with `profile` set to
`pilot-file`. The configured administrator must approve a request created by a
different operator. Allow only the authorized disposable endpoint to poll or
send acknowledgement and result requests for that scan. Enable the managed scan
flag only after an operator authorizes the controlled native test. If a receipt
is unavailable or the lease expires, retain both the attempt and the journal;
this disposable mode offers no recovery-grant bypass.

### Before starting a disposable scan

Run the new check modes with the existing protected service configuration and
`INTELSOC_RESPONSE_MANAGED_SCAN_PILOT` unset in the check process. Use the
service identity for each check. Linux uses
`python -I -B launch-managed-linux.py observer-check` and then
`python -I -B launch-managed-linux.py agent-check`. The observer check reads the
existing private key and checks the protected scan inputs. It never creates a
key or opens the listener. The agent check requires the exact configured
credential, action and existing journal path and instance. It reads the journal,
sends an empty-capability timing heartbeat and authenticates the already
listening observer via a readiness-only connection.

The Windows pilot launcher accepts `observer-check` and `agent-check` with
its existing `-I -S -B` invocation, pinned lab identity, two SIDs and Defender
path. Supply the existing action, credential UUID and journal instance to the
agent check. The observer check reads the existing DPAPI key, validates private
storage and confirms read access to the Defender Operational event channel.
These checks neither invoke a scanner nor send an authorization. Run the agent
check only once the approved observer service is listening. An observer check
pass establishes static prerequisites. Independent scan completion still
requires the protected observer and backend verification lifecycle.

After a separately approved run, read the persisted result from the disposable
acceptance PostgreSQL database with the exact UUIDs from the acceptance run.
Use the existing protected database role and connection credentials.

```text
psql -X -h 127.0.0.1 -p 25433 -d intelsoc_response_acceptance -U READ_ONLY_ROLE -v action_id=ACTION_UUID -v attempt_id=ATTEMPT_UUID -v device_id=DEVICE_UUID -v credential_id=CREDENTIAL_UUID -f deployment/response/verify-disposable-attempt.sql
```

The report checks persisted approval, correlated audit transitions and
reversal lineage. Retain independent endpoint evidence for acceptance. A
database row alone cannot establish that the target action ran on the host.
For other actions, keep acceptance fixtures disposable and exact. Use a single
held child process for `kill_process`, a test-peer address with independent
management connectivity for the IP pair, a dedicated local fixture account
with an unaffected control account for the account pair, and one reserved
`.test` name with an unaffected control lookup for the domain pair. Test
reversals against the exact original fixture and recorded ownership. Keep
isolation and restoration gated pending positive owned-drop attribution and
independent recovery-path validation.

The Common Response Agent packages have separate execution-disabled service
entrypoints for Windows SCM and Linux systemd. See
[Common Response Agent acceptance](../../docs/COMMON_RESPONSE_AGENT_ACCEPTANCE.md)
for setup, lifecycle checks, and the remaining protected peer requirements.

## Production clock-health requirements

The isolated launchers also accept `--execution-preflight`. Run it as the
existing service identity with `INTELSOC_RESPONSE_JOURNAL_PATH` and
`INTELSOC_RESPONSE_JOURNAL_INSTANCE` set to the protected, previously
provisioned journal and its UUID. It inspects the journal without opening it
for writes or attempting SQLite recovery, and checks for unresolved work
before sending an authenticated timing heartbeat with empty capabilities.
It prints a fixed status, timing health and, when available, the uncertainty
in milliseconds. Exit code 0 means these checks passed. Observer availability,
native privileges and managed execution readiness require separate checks.

Automatic clock-health monitoring and policy-compliant synchronization are
required before enabling response execution in production. Windows Time on
Windows and the managed time service on Linux must use organization-approved
time sources. The backend and its database hosts are subject to the same time
policy. Time synchronization is managed by the deployment or operating system
and requires no clock-setting privilege for the response agent.

Monitor synchronization status, source, age of the last successful sync,
clock steps, and authenticated endpoint-to-backend timing bounds. Alert when
timing is stale or outside the execution gate. Keep ordinary heartbeats
available for diagnosis while blocking native capability advertisement and new
dispatch on timing uncertainty. Preserve existing attempts and journal records
for reconciliation. Recovery requires fresh authenticated measurements that
pass the existing gate. Never extend signed command validity or leases to
compensate for clock health.

Production acceptance requires inducing a clock offset, a clock step, loss of
the approved time source, and high transport latency on disposable hosts.
Verify that each unsafe condition blocks execution, generates an actionable
health signal, and recovers after stable synchronization.

### Authenticated timing rollout

Set `INTELSOC_RESPONSE_TIMING_HEALTH=1` on a test cohort to enable advisory
timing on ordinary heartbeats. Updated gateways must preserve the optional V1
timing nonce, server-time and health headers on the existing heartbeat route.
Requests retain their existing authentication and rate limits. Older gateways
or backends that omit the timing reply leave the agent's timing unavailable but
still allow its ordinary heartbeat. No API operation or stored enrollment data
changes.

The endpoint logs the timing state and uncertainty width. The authenticated
server heartbeat log associates the endpoint's previous timing state with its
device ID. Treat it as endpoint-reported health and mark reports missing or
stale when they stop arriving. The nonce is excluded from both logs. A timing
anchor stays in memory for at most 90 seconds. Replies taking more than two
seconds are rejected and clock discontinuities invalidate an anchor. Windows
uses biased and unbiased interrupt-time counters, and Linux uses boot and
active monotonic counters. Clock comparisons detect suspend and clock steps
above the sampling thresholds. Every process restart starts without an anchor.

### Coordinated Windows Defender timing pilot

The Windows pilot launcher includes an opt-in `managed-scan-service` mode
for the separate `IntelSOC-ResponseManagedPilot` SCM identity. The existing
heartbeat service stays the default. With execution disabled, the managed SCM
mode loads the enrolled credential inside the service and starts heartbeat
without opening the Defender journal or requiring an observer. Managed polling requires authenticated
timing and `INTELSOC_RESPONSE_MANAGED_SCAN_PILOT=1` in administrator-managed
service configuration. The pilot still requires its pinned action and
independent observer. On restart, unresolved journal work suspends polling.
While running, empty polls can repeat. An uncertain or completed delivery
ends polling and leaves capability-free heartbeats running. A stop request
prevents another poll and allows a previously started operation to finish
under its existing signed expiry and lease.

The `managed-observer-service` mode uses a separate
`IntelSOC-DefenderPilotObserver` SCM identity. It loads the existing
observer key under the pinned observer SID and serves the existing
SID-restricted handoff. Stop requests close an idle listener and drain
an observation already in progress. Both managed modes remain scoped to
one configured action. Install them only in an isolated acceptance
environment. Live SCM acceptance is pending. Leave the opt-in unset for
ordinary heartbeat deployment.

The Linux scan pilot and observer units allow up to three starts per 120
seconds with a five-second delay after an abnormal termination. A deliberate
stop or an ordinary exit does not restart the pilot. The agent still checks
its journal before polling and the independent observer retains its durable
claim. Native systemd and SCM acceptance must confirm those behaviors with
execution disabled on disposable hosts before deploying enabled packages.

The legacy clock gate and Linux receipts retain their existing behavior. For
one scoped Windows lab action, the backend can opt into
`authenticated_defender_timing=True` and both installed pilot roles must use
`--authenticated-timing`. The new mode requires an authenticated timing
heartbeat before polling and binds the same timing tracker to the durable
journal. The entire time interval must fit the original signed window at
receipt and at the claim checks, including after the claim commits.

The observer issues a one-use nonce over the SID-restricted pipe. The server
signs an acknowledgement for that nonce with the same trusted key as the
action, using a separate signature domain. The proof binds the action, attempt,
device, credential, envelope digest and original expiry. The observer measures
its own exchange, checks the proof before claiming, and bounds the scan by the
existing acknowledgement and authorization window. The versioned receipt
preserves Defender event correlation and the fixture hash. The backend checks
the observer signature and acknowledgement, then uses database time for the
evidence check and caps finalization at the original expiry, even if a lease
lasts longer. The new verifier requires the entire observed interval to be
within the existing freshness budget. An uncertain or late scan remains for
reconciliation.

Use `timing-check` under the existing Windows agent account before creating a
fresh approval request. This sends an ordinary authenticated heartbeat with
timing headers and never polls or scans. Keep the timed backend and both
endpoint roles paired when enabling execution. Before broad rollout, verify
physical suspend, time-source failure, database failover and late or conflicting
native evidence on the supported platforms.

## Disposable-host acceptance checklist

1. Validate the bundle and pinned TLS/signing configuration before enrollment.
   Confirm a wrong identity, missing credential, unsafe storage or bad pin
   prevents service operation. On Windows check effective NTFS and vault
   access under both the service logon and a second ordinary account. On
   Linux check actual UID, ownership, permissions, local backing and
   second-user denial.
2. Enroll once as the service identity against the isolated lab gateway.
   Start the service. Confirm there are only authenticated heartbeat
   requests, with no native capabilities. After stop, confirm the process
   exits and no further requests arrive. Manually restart and verify the same
   credential is loaded; repeat after reboot.
3. Reject or revoke the synthetic credential at the lab gateway. Confirm the
   loop stops on HTTP 401 or 403 without supervisor restart. Confirm no
   changes to Fluent Bit, journal files, action records or dispatch barriers.

The repository tests exercise synthetic SCM delivery, intercepted HTTPS and
the unit configuration. Existing Windows tests exercise the current account's
native vault when run on Windows. Service-account profile persistence, SCM
and systemd supervision, and host-level filesystem controls require the
disposable-host checks above.

### Consolidated IP pair acceptance

1. Keep native execution and automatic response disabled. Validate the
   installed Windows SCM and Linux systemd lifecycles, credential storage,
   protected actuator claim store, observer key separation and management
   reachability on one disposable host per platform. An endpoint with
   missing prerequisites must stay capability-free.
2. Complete the primary action's acknowledged permit and the independent
   packet collector and expiry supervisor before enabling the pair. With
   separate operator approval, use the dashboard to block and unblock one
   exact disposable test address per platform. Confirm both directions,
   management reachability and unchanged unrelated rules in each case.
3. Repeat acceptance with a service restart after a native claim, a lost
   result response and a timed expiry. The original action must never run
   again. Only committed completion can be recovered automatically. An
   uncertain outcome stays blocked. Keep automatic response disabled.

For the unresolved Defender attempt, inspect the retained Windows process
termination audit and Defender Operational completion or failure events on
the original endpoint. Pair by the known process creation record, process
identity and timestamp window. Record bounded event IDs, times and exit
status. Preserve the existing attempt if those records are absent or
inconclusive.
