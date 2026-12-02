# Disposable protected-file scan acceptance

Run Linux first, then Windows. Each run needs its own disposable PostgreSQL
storage, Redis instance, signing and observer trust, enrolled device and
journal. The one-shot factory expects one registered device, one action and
zero attempts at startup. Keep each completed database and endpoint journal
intact. To run the other platform, stop the disposable processes and map
fresh storage to the same acceptance ports. The main installation and old
pilot identities are outside this procedure.

## 1. Pareezyy — stage and authorize one run

1. From the repository root, build current source packages into a new folder.

   ```powershell
   & .\backend\.venv\Scripts\python.exe -I -B .\deployment\response\build-final-acceptance.py --output .\dist\disposable-scan-acceptance
   Get-Content .\dist\disposable-scan-acceptance\SHA256SUMS
   ```

2. Provision the separate PostgreSQL and Redis instances on loopback. Use a
   dedicated database name `intelsoc_response_acceptance` and the disposable
   role and password from protected configuration. Apply migrations once to
   that freshly provisioned database. The following commands assume the
   approved disposable credentials are already loaded in the shell.

   ```powershell
   $env:POSTGRES_HOST = '127.0.0.1'
   $env:POSTGRES_PORT = '25433'
   $env:POSTGRES_DB = 'intelsoc_response_acceptance'
   $env:REDIS_HOST = '127.0.0.1'
   $env:REDIS_PORT = '26380'
   $env:INTELSOC_DASHBOARD_ORIGIN = 'https://localhost:10443'
   Get-ChildItem .\backend\migrations\*.sql | Sort-Object Name | ForEach-Object {
       & psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 25433 -U $env:POSTGRES_USER -d $env:POSTGRES_DB -f $_.FullName
       if ($LASTEXITCODE) { throw "Disposable migration failed" }
   }
   ```

3. Use the existing disposable bootstrap workflow for operator accounts,
   device registration, response enrollment and a fresh journal. If using
   the ordinary backend for bootstrap, run it with the verified disposable
   settings only, on loopback, with signing credentials unset and ingress
   limited to private operator routes and enrollment/heartbeat. Use a
   separate administrator and requester. From the private dashboard, submit
   exactly one manual `scan_endpoint` with
   `parameters={"profile":"pilot-file"}`, `directly_authorized=false` and a
   future execution deadline. Leave it pending. Record the action, device,
   credential and approver UUIDs. Use the existing [secure enrollment
   procedure](RESPONSE_AGENT_ENROLLMENT.md). Never pass the token through
   a service command line.

   If the disposable bootstrap backend is stopped, launch it from the
   `backend` folder in the protected disposable environment:

   ```powershell
   & .\.venv\Scripts\python.exe -B -m uvicorn app.main:app --host 127.0.0.1 --port 18000
   ```
4. Obtain the platform observer public key and fingerprint from its
   dedicated identity. Verify them independently. Load the disposable
   dispatch signing pair only into the acceptance backend environment.
   Configure the protected values below. A distinct loopback-only private
   dashboard and isolated HTTPS gateway must both proxy to disposable
   `127.0.0.1:18000`. Limit the endpoint ingress to the authorized endpoint
   and enroll, heartbeat, poll, ack and result routes. The repository lab
   tunnel configuration is endpoint-only. Keep its separate private
   dashboard ingress outside the public tunnel.

   | Backend setting | Value |
   |---|---|
   | `INTELSOC_DISPOSABLE_SCAN` | `1` |
   | `INTELSOC_ACCEPTANCE_PLATFORM` | `linux` or `windows` for this run |
   | `INTELSOC_ACCEPTANCE_ACTION_ID`, `INTELSOC_ACCEPTANCE_DEVICE_ID`, `INTELSOC_ACCEPTANCE_CREDENTIAL_ID`, `INTELSOC_ACCEPTANCE_APPROVER_ID` | Exact recorded UUIDs |
   | `INTELSOC_ACTION_SIGNING_PRIVATE_KEY`, `INTELSOC_ACTION_SIGNING_PUBLIC_KEY`, `INTELSOC_ACCEPTANCE_SIGNING_PIN` | Protected disposable signer and independently verified public pin |
   | `INTELSOC_ACCEPTANCE_OBSERVER_PUBLIC_KEY`, `INTELSOC_ACCEPTANCE_OBSERVER_PIN` | Independent observer public key and verified pin |

5. Stop the disposable bootstrap backend, then run the scoped factory and
   worker in separate shells with the same disposable DB settings. Start only
   one factory process. Enable neither reload nor multiple workers. Only the
   factory needs signing material.

   ```powershell
   Set-Location backend
   & .\.venv\Scripts\python.exe -B -m uvicorn app.disposable_scan_app:create_app --factory --host 127.0.0.1 --port 18000
   ```

   ```powershell
   Set-Location backend
   & .\.venv\Scripts\python.exe -B -m app.workers.response_worker
   ```

6. Run the endpoint checks below with execution disabled in the check process.
   Once the scoped observer is ready, have the configured administrator approve
   the exact pending action in the private dashboard. Wait for `QUEUED`. Start
   only the managed agent for that run. If anything becomes uncertain after
   delivery, preserve that attempt and journal and stop the test. The factory
   intentionally refuses to start again after an attempt has been recorded.

## 2. Authorized disposable Linux endpoint

1. Verify the Linux ZIP against the independently confirmed archive digest
   using `verify-final-acceptance.py` before extraction. Stage its existing
   launcher and units in the locations in the supplied systemd files. Use
   protected `heartbeat.conf` and `managed-scan.conf` for the fresh device.
   Reuse the dedicated `intelsoc-response` and `intelsoc-scan-observer`
   service roles on this disposable host. The shared scan config contains
   `INTELSOC_RESPONSE_PILOT_ORIGIN`, `INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID`
   and `INTELSOC_RESPONSE_PILOT_ACTION`. The agent-only config has the
   existing journal path and instance. Keep recovery grants unset.
2. Protect the existing ClamAV signature directory and exact
   `/opt/intelsoc-scan-pilot/fixture.txt` with the pinned fixture hash from
   `app/response/lab_scan_receipt.py`. Use the provisioned separate observer
   key directory. Run `observer-pin` under the observer identity with its
   protected configuration and execution opt-in unset to obtain the public
   pin. Run `observer-check` the same way. The command inside that identity's
   protected environment is:

   ```bash
   sudo systemd-run --wait --pipe --collect -p User=intelsoc-scan-observer \
     -p EnvironmentFile=/etc/intelsoc-response/managed-scan.conf \
     -p InaccessiblePaths=/var/lib/intelsoc-response \
     /usr/bin/env -u INTELSOC_RESPONSE_MANAGED_SCAN_PILOT \
     /opt/intelsoc-response/venv/bin/python -I -B /opt/intelsoc-response-managed/launch-managed-linux.py observer-check
   ```

3. After explicit authorization to stage the observer, set the managed scan
   opt-in to `1` in the disposable service configuration. Verify the native
   units and start only the observer. While it is listening, run the agent
   check under the agent identity with the existing protected environment and
   the execution opt-in unset in that check process.

   ```bash
   sudo systemd-analyze verify /etc/systemd/system/intelsoc-linux-scan-{observer,pilot}.service
   sudo systemctl daemon-reload
   sudo systemctl start intelsoc-linux-scan-observer.service
   ```

   ```bash
   sudo systemd-run --wait --pipe --collect -p User=intelsoc-response \
     -p EnvironmentFile=/etc/intelsoc-response/heartbeat.conf \
     -p EnvironmentFile=/etc/intelsoc-response/managed-scan.conf \
     /usr/bin/env -u INTELSOC_RESPONSE_MANAGED_SCAN_PILOT \
     /opt/intelsoc-response/venv/bin/python -I -B /opt/intelsoc-response-managed/launch-managed-linux.py agent-check
   ```

4. After server-side approval and queueing, start the scoped agent. Use
   `journalctl -u intelsoc-linux-scan-pilot -u intelsoc-linux-scan-observer`
   locally for the terminal result. The matching signer's ClamAV evidence
   must show one clean protected file and unchanged fixture hash.

   ```bash
   sudo systemctl start intelsoc-linux-scan-pilot.service
   ```

## 3. Authorized disposable Windows endpoint

1. Verify the Windows ZIP before extraction. Use the protected real CPython
   base interpreter, isolated dependencies and existing hash-pinned
   `enroll-handoff.py` DPAPI helper as required by the Defender launcher.
   Preserve ordinary Windows service restrictions. Provision separate
   dedicated agent and observer identities, the protected ledger and journal
   paths, the non-remediating Defender executable and the exact harmless
   Defender fixture used by the launcher. The observer must be able to
   read its protected DPAPI key and Defender Operational events.
2. In the protected environment of both identities, set
   `INTELSOC_RESPONSE_DISPOSABLE_WINDOWS_SCAN=1`,
   `INTELSOC_RESPONSE_PILOT_ORIGIN` to the exact disposable HTTPS URL, and
   `INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID` and
   `INTELSOC_RESPONSE_PILOT_ACTION` to the exact UUIDs. Supply the same
   verified public manifest to both roles and keep the credential itself
   exclusively in the agent account. The disposable origin must differ
   from the historical pilot origin.
3. Set these PowerShell variables from the authorized fixture records in
   the protected shell. Use the existing approved installer preflight for
   the interpreter and Authenticode-verified Defender executable.

   ```powershell
   # $python and $launcher are full protected paths.
   # $observerSid, $agentSid, $defender, $actionId, $credentialId and $journalId are the verified scope.
   $scopeArgs = @('--observer-sid', $observerSid, '--agent-sid', $agentSid, '--defender', $defender,
                  '--action', $actionId, '--credential-id', $credentialId)
   Remove-Item Env:\INTELSOC_RESPONSE_MANAGED_SCAN_PILOT -ErrorAction SilentlyContinue
   # Run under the observer identity. Use observer-pin once when initializing a new observer key.
   & $python -I -S -B $launcher observer-check @scopeArgs
   if ($LASTEXITCODE) { throw 'Observer check failed' }
   ```

   If the new disposable agent's journal has not been initialized yet, run
   the following once under the agent identity with execution disabled.
   Record the returned instance as `$journalId`. An existing journal must
   be reused with its original pinned instance.

   ```powershell
   & $python -I -S -B $launcher initialize-journal @scopeArgs
   if ($LASTEXITCODE) { throw 'Disposable journal initialization failed' }
   ```

4. Register the two own-process services using the existing [SCM installation
   procedure](COMMON_RESPONSE_AGENT_ACCEPTANCE.md), dedicated credentials and
   administrator-managed Environment MultiString. Use these launcher modes
   and arguments for the service command lines:

   | SCM service name | Launcher mode and required arguments |
   |---|---|
   | `IntelSOC-DefenderPilotObserver` | `managed-observer-service`, all scope arguments, `--authenticated-timing --observer-wait-seconds 600` |
   | `IntelSOC-ResponseManagedPilot` | `managed-scan-service`, all scope arguments, `--authenticated-timing --journal-instance JOURNAL_UUID` |

   From elevated PowerShell, register only on the disposable host. Use
   `$agentAccount` and `$observerAccount` for the two existing dedicated
   accounts. This assumes the verified protected paths and scope variables from
   step 3 are loaded in this shell too.

   ```powershell
   $observerService = 'IntelSOC-DefenderPilotObserver'
   $agentService = 'IntelSOC-ResponseManagedPilot'
   if (Get-Service -Name $observerService,$agentService -ErrorAction SilentlyContinue) {
       throw 'A pilot service already exists. Preserve the existing installation.'
   }
   $quotedScope = ($scopeArgs | ForEach-Object {
       if (-not $_ -or $_ -match '["\r\n]') { throw 'Invalid scope argument' }
       '"{0}"' -f $_
   }) -join ' '
   $base = '"{0}" -I -S -B "{1}"' -f $python,$launcher
   $observerCredential = Get-Credential -UserName $observerAccount -Message 'Disposable observer service account'
   $agentCredential = Get-Credential -UserName $agentAccount -Message 'Disposable response service account'
   New-Service -Name $observerService -Credential $observerCredential -StartupType Manual `
       -BinaryPathName "$base managed-observer-service $quotedScope --authenticated-timing --observer-wait-seconds 600"
   New-Service -Name $agentService -Credential $agentCredential -StartupType Manual `
       -BinaryPathName "$base managed-scan-service $quotedScope --authenticated-timing --journal-instance $journalId"
   ```

   After authorization, populate the two new services with the same protected
   public settings from the disposable configuration. Start the observer
   first. The journal instance is supplied on the agent's command line.

   ```powershell
   $names = @('URL','DEVICE_ID','CA_FILE','TRUSTED_KEYS_FILE','TRUSTED_KEYS_SHA256',
              'TRUSTED_KEY_FINGERPRINTS','DISPOSABLE_WINDOWS_SCAN','PILOT_ORIGIN',
              'PILOT_ACTION','PILOT_CREDENTIAL_ID')
   $entries = foreach ($name in $names) {
       $key = "INTELSOC_RESPONSE_$name"
       $value = [Environment]::GetEnvironmentVariable($key, 'Process')
       if ([string]::IsNullOrWhiteSpace($value)) { throw "Missing disposable setting $key" }
       "$key=$value"
   }
   $entries = [string[]]($entries + 'INTELSOC_RESPONSE_MANAGED_SCAN_PILOT=1')
   foreach ($name in @($observerService,$agentService)) {
       $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
       New-ItemProperty -LiteralPath $serviceKey -Name Environment -PropertyType MultiString -Value $entries -ErrorAction Stop |
           Out-Null
   }
   Start-Service IntelSOC-DefenderPilotObserver
   ```

   Run this check under the dedicated agent account with the same disposable
   settings and the opt-in unset in that check process.

   ```powershell
   Remove-Item Env:\INTELSOC_RESPONSE_MANAGED_SCAN_PILOT -ErrorAction SilentlyContinue
   & $python -I -S -B $launcher agent-check @scopeArgs --journal-instance $journalId
   if ($LASTEXITCODE) { throw 'Agent check failed' }
   ```

5. After separate operator approval and queueing, start
   `IntelSOC-ResponseManagedPilot`. Confirm the two SCM service statuses
   using `Get-Service IntelSOC-DefenderPilotObserver,IntelSOC-ResponseManagedPilot`.
   Defender exit code alone cannot establish acceptance. The observer must
   independently correlate the nonremediating custom scan start and terminal
   completion for the same protected fixture and signed attempt.

   ```powershell
   Start-Service IntelSOC-ResponseManagedPilot
   ```

## 4. Confirm and close each run

Use the private dashboard and the [disposable evidence report](../deployment/response/README.md#before-starting-a-disposable-scan)
to confirm the exact attempt reports `SUCCEEDED`, `postcondition_verified`
and `verified_completion_recorded`. Retain protected native observer
evidence, the matching journal and audit history, and confirm capabilities
withdraw after the attempt. Stop the disposable agent and observer and
remove the managed execution opt-in from their disposable configuration.
Keep all records and any `UNKNOWN` outcome intact. A readiness probe,
isolated test or standalone scanner run does not close either acceptance.
