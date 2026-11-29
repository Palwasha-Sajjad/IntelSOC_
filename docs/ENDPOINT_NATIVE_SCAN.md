# Disposable endpoint scan adapters

The Defender and ClamAV adapters share one post-acknowledgement interface. The pilot accepts only the signed, manually authorized `scan_endpoint` profile `pilot-file`. The profile maps to one administrator-provisioned, nonempty local regular file of at most 1 MiB. Neither the envelope nor the operator supplies a filename, executable, flags or signature database path. A pilot deployment must protect the scanner, target and their parent directories from writes by the service identity and other untrusted accounts.

The entry point checks the recorded action and attempt, then takes a fresh journal claim for the exact envelope digest before starting the scanner. The existing claim revalidates evidence of authorization, current signing trust, credential, device and expiry. The subprocess timeout is capped at 45 seconds and reduced to leave at least 10 seconds before signed expiry. Dispatch bounds signed expiry by the original lease and execution deadline. The margin is a pilot budget for reporting and verification. Measure it on each disposable host. A late exit or timeout leaves an unverified observation and does not trigger a repeat. An interruption after the claim requires the existing explicit reconciliation process.

The adapter stores only the existing `EFFECT_UNVERIFIED` or `HANDLER_ERROR` journal observation. Scanner output stays out of the journal and API. An exit code or timeout alone cannot establish which file was scanned or establish a verified success, failure or cancellation. Use the existing backend outcome verifier and finalization transaction for definitive outcomes. Their evidence must come from an independently trusted source correlated to the exact action, attempt, device, credential, owner, authorization digest, outcome and original time window.

## Windows pilot

Use the installed Microsoft Defender `MpCmdRun.exe` from its administrator-controlled platform directory on a local fixed NTFS drive. Verify the executable and fixture ACLs, trusted binary identity and access under the dedicated account. Use a Defender custom scan with post-detection remediation disabled. Microsoft documents that this mode ignores Defender file exclusions and suppresses post-detection event entries. A disposable pilot must use an expressly approved fixture outside excluded scope. Exit code 2 can indicate a detection or scanner error, so it yields an unresolved local error observation.

Microsoft documents running `MpCmdRun.exe` from an elevated prompt. Verify whether the dedicated, unelevated account can run the exact custom scan and whether the expected completion evidence is available in this mode. Preserve the existing service account privileges. If this prerequisite fails, leave Windows scan capability disabled. Independently check Defender scan-start and completion events for a matching scan ID, account, target and time window. If the selected scan mode does not produce sufficient evidence, the backend must leave the outcome unresolved.

## Linux pilot

Use an administrator-installed `clamscan` and an explicitly provisioned root-controlled directory of official signatures on a trusted local filesystem. The scan account needs read and traversal access to the fixture and signatures, execute access to the scanner and any private temporary storage needed by the engine. The adapter refuses root execution and rejects group- or world-writable Linux path components. Deployment must verify mount and ACL constraints separately. No ClamAV TCP service is needed.

The adapter requires official signatures with a seven-day maximum age and disables file and directory symlink following. It supplies no file mutation flags. Exit codes 0 and 1 provide a local observation only. On a disposable host, independently verify the actual scanner invocation and completed scan of the fixed fixture under the service account. Confirm that database loading plus scanning fit the existing signed expiry and attempt lease. Missing signatures, permission failures, skipped targets and overruns must not establish definitive outcomes.

## Capability exposure

The adapters are unwired. Existing heartbeat capability advertisement remains empty. Provisioning a scanner or finding its binary is insufficient to advertise `scan_endpoint`. Each platform must pass its own dedicated-account, storage, bounded-completion and independent-evidence checks before enabling the capability in an authorized pilot. Other response actions continue to use the existing Response Engine contracts.
