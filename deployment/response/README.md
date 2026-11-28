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
