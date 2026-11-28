# Endpoint execution journal

RE-020 supplies a local SQLite persistence API for synthetic verified receipt and lifecycle tests. The agent CLI and heartbeat runtime do not open the journal. Production polling, network acknowledgement, result reporting, native execution and automatic response remain disabled.

## Provisioning and storage

Provide an absolute database path in an administrator-provisioned local directory. An explicit `ExecutionJournal.initialize(path, config, credentials)` reserves a new file exclusively. It refuses an existing file or sidecar. Retain the returned `instance_id` in administrator-controlled provisioning separate from the journal. Reopen using `ExecutionJournal.reopen(path, config, credentials, expected_instance_id=...)`. Reopening requires the existing file and checks the instance ID, device UUID, normalized HTTPS origin, schema version, schema objects, SQLite integrity and saved entries. Credential replacement does not change the journal identity.

On Linux the path must have trusted, non-group-writable and non-world-writable ancestors, a service-owned directory with mode `0700`, and service-owned regular database and rollback-journal files with mode `0600`. On Windows provision a local NTFS directory with an inheritable ACL restricting file access to the intended agent service account, SYSTEM and authorized administrators. Protect ancestor directories from untrusted replacement. The application checks local drive classification, path shape, reparse points and regular-file identity. Windows ACL provisioning is an administrator responsibility. The checks depend on trusted mount and drive configuration and stable paths. They do not protect against privileged local tampering.

The journal uses standard-library `sqlite3` with SQLite 3.37 or later for strict tables. It uses rollback-journal `DELETE` mode, `synchronous=FULL`, in-memory temporary storage, and a 250 ms SQLite busy timeout. Operations use `BEGIN IMMEDIATE` so receipt uniqueness and compare-and-transition updates share the same transaction. An error before commit rolls back the entire operation. SQLite may restore a checked rollback journal after interruption. Unexpected WAL or SHM files are refused. The database and rollback journal are both within the protected directory. Durability relies on the local filesystem and storage honoring SQLite sync requests. A failed initialization may leave an incomplete file for administrator inspection.

Missing files, incompatible databases and unexpected replacement of an open file fail closed. SQLite schema v2 requires the original signed envelope. A v1 development journal lacks the signature and is refused without modification. Preserve it for administrator-mediated reconciliation. There is no automatic migration or signature reconstruction. Never reinitialize a missing operational journal or discard replay history to unblock execution. An instance pin cannot detect offline restoration of an older copy carrying the same pin. Backups, deliberate deletion and storage rollback require your own reconciliation against backend history before trusting local state. There is no automatic reset, replay-record cleanup or retention policy.

## Receipt and replay

`receive` accepts the original signed envelope bytes and reads the current dedicated credential through the provisioned credential-store interface. The journal runs the existing strict verifier with configured signing trust, device and credential binding, platform compatibility and local protected-target checks. It rechecks time before saving the receipt. The journal stores the exact canonical envelope, including its original Ed25519 signature, and its complete SHA-256 digest. Indexed action and attempt IDs must match the signed fields. Action type, parameters, credential and device IDs, fingerprint, deadline and mitigation duration are read from the envelope. The protected journal can contain sensitive targets. Treat it as restricted local data. Bearer credentials, enrollment tokens and private signing keys are excluded.

A new receipt returns true. An identical, still-valid replay returns false without changing history. A conflicting digest, action or attempt is rejected, including a newly signed attempt for a previously recorded action after credential rotation. Replaying an expired or stale-credential envelope also fails verification. An intact synchronized clock is required. At the signed expiry, new acknowledgement intent, confirmation and execution claims are refused. Receipt provides no additional validity and expresses no authority to perform a native action.

## Local lifecycle and recovery

| State | Durable meaning |
| --- | --- |
| `RECEIVED` | A valid authorization was stored. No acknowledgement intent was recorded. |
| `ACK_PENDING` | A future acknowledgement intent was persisted. Its delivery may be uncertain. |
| `ACKNOWLEDGED` | A future adapter may persist a confirmed acknowledgement. |
| `EXECUTING` | A local execution claim was persisted for the exact action and attempt. |
| `OUTCOME_RECORDED` | A bounded local observation was saved. Current codes record only an unverified effect or a handler error. |
| `REPORTED` | A future adapter may persist an observation-delivery marker. The effect remains unresolved. |
| `RECOVERY_REQUIRED` | An acknowledgement or claim was interrupted. Reconciliation is required. |
| `EXPIRED` | A receipt expired without acknowledgement intent. The replay record is retained. |

Each change stores its local timestamp. Equivalent repetitions return false, which never grants a new execution claim. Contradictory or out-of-order changes are rejected. Before a new acknowledgement or execution claim, the journal compares the stored envelope with its digest and reverifies the exact signature, current signing trust, current credential, deadline, platform and protected targets. Other unresolved rows block new claims. After commit it rereads the committed record, matches the original envelope and transition, reverifies it, and makes a final clock, credential and key-trust check. Rejection leaves the committed transition for recovery. Historical inspection checks record structure and digest and can read expired records and records associated with retired keys or credentials. Historical readability conveys no current authorization. Outcome and reported markers do not establish a verified success or release that barrier.

`claim_instruction(action_id, attempt_id, expected_digest=...)` compares the expected complete-envelope digest before advancing the claim under the SQLite write transaction. It returns the immutable IDs, digest and typed action from the same authorization after post-commit verification succeeds. An equivalent repeat returns `None`. Existing `claim_execution()` callers retain their Boolean contract. Historical `get()` reads do not produce a typed claim.

Run explicit recovery only once no live execution owner can remain. It is transactional and idempotent. Unexpired `RECEIVED` entries remain unstarted, expired unstarted entries become `EXPIRED`, and acknowledgement intent, acknowledged-but-unstarted work and interrupted execution become `RECOVERY_REQUIRED`. Saved observations survive expiry and restart for later reconciliation. There is no automatic redispatch, rollback or report.

SQLite cannot atomically commit a native operating-system side effect together with its journal transaction. A future native integration must separately verify postconditions and reconcile any interrupted action. Future owned mitigation records can reference the existing action and attempt, and add resource identity, observed application time, a rollback deadline and verified rollback outcome. This phase stores the signed mitigation duration but does not compute an expiry from an unverified execution time.
