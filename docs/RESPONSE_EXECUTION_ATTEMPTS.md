# Response execution attempt foundation

Migration 019 adds `response_execution_attempts`. Response actions retain their existing lifecycle and remain the only queue. Each attempt has a nonzero UUID and is scoped to its parent action, the registered device, the bound Response Agent credential, and an internal owner UUID. Same-device foreign keys and a partial unique index protect binding and permit only one unresolved attempt per action. Closed attempts remain as history. The lease index covers reservations and issued or executing attempts. This phase provides internal persistence and service methods.

## Lifecycle and lease

| Attempt | Response action | Meaning |
| --- | --- | --- |
| `RESERVED` | `QUEUED` | One internal owner holds a lease. No authorization has been recorded. |
| `ABANDONED` | `QUEUED`, `CANCELLED`, or `EXPIRED` at closure | No authorization was recorded. Only a still-eligible queued action can obtain a fresh attempt. |
| `DISPATCHED` | `DISPATCHED` | The issuance barrier is recorded. Receipt and execution are unconfirmed. |
| `EXECUTING` | `EXECUTING` | The bound agent acknowledged starting the action. The outcome is unconfirmed. |
| `SUCCEEDED`, `NO_OP`, `FAILED` | Same | A trusted result adapter attested to a definitive, verified outcome. |
| `UNKNOWN` | `UNKNOWN` | The result is indeterminate after issuance. The attempt remains unresolved. |

Reserve with a fresh internally assigned attempt UUID and owner UUID. Repeating a matching live reservation returns the existing row without extending its lease or adding an audit event. A different owner or attempt cannot take over a live or unresolved attempt. Future claimers can select candidate IDs through the existing queued-action index and then call the reservation service. A conflict is contention or ineligibility, and it carries no permission to deliver.

Lease durations are integral seconds from 1 through 300. The database clock supplies acquisition, renewal, and transition times. At `now >= lease_expires_at`, the lease is expired. A renewal requires the same owner and current device and credential. It extends from the current database time and leaves later expiries intact. An available lease does not override the action deadline. Issuance expiry must fall after the recording instant and no later than the current lease expiry, execution deadline, or the signed protocol's 60-second maximum. A recorded issuance cannot be recorded again.

Cancellation and action expiry already serialize on the action row. They abandon an existing reservation in the same transaction and attach its ID to the existing audit event. The action state machine refuses ordinary cancellation after issuance. Lease reconciliation abandons only a recorded unissued reservation. After issuance, it marks both attempt and action `UNKNOWN` and retains the issuance and acknowledgement history. An inconclusive authenticated result has the same unresolved effect. Lease expiry conveys neither a verified failure nor rollback. This phase provides no path from `UNKNOWN` to a new claim.

## Eligibility and identity

Reservation and the issuance barrier use policy, action, attempt, device, credential, and heartbeat locks in that order, followed by linked evidence. Credential operations serialize on the device and take the credential lock in the same order. Eligibility requires an existing queued primary action, persisted operator approval, a current trusted policy, exact validated parameters and target, an open deadline, and an active compatible device. Delegated approval must still satisfy current delegation rules and match the current policy revision. Linked evidence is rechecked, including exact source IP for delegated IP blocking and IP recommendations.

The bound credential must be current and have its own online heartbeat reporting the action type. Reported availability and capabilities describe technical eligibility. Policy, operator approval, protected targets, and the server's trusted scanner designation remain authoritative. Automatic response stays disabled.

Acknowledgement and result calls require a provenance-validated agent principal matching the device and credential before locking. They recheck device status, credential ownership and validity, attempt ownership, and lifecycle inside the transaction. Identical acknowledgement or outcome repeats return the current attempt without audit or state changes. Conflicting results and out-of-order transitions fail. The acknowledgement records the authenticated agent's report that execution has started. A definitive result needs a prior start acknowledgement and the verification described below. Outcome codes distinguish a verified achieved postcondition, an already satisfied postcondition, verified failure, and inconclusive execution. Valid result reports can arrive after the issuance expiry or execution deadline while the ownership lease is live. A future endpoint adapter must verify the actual start and result against its journal and authorization.

## Outcome verification boundary

Authenticated reports identify the reporting endpoint and its claimed outcome. A definitive report returns the current acknowledged attempt without persisting the report or a terminal state. This keeps the existing schema and leaves the attempt unresolved. An inconclusive report can still put an issued attempt into UNKNOWN.

The server composes the execution service with an optional trusted verifier. From a short transaction the service obtains an authoritative attempt snapshot and a database timestamp. After releasing the locks, it calls that verifier with the action, attempt, device, credential and owner IDs, the exact outcome code, the immutable authorization digest and expiry, and the issuance and start timestamps. The adapter is responsible for obtaining and evaluating evidence through its own trusted context. A future native handler must measure the OS postcondition, associate evidence with the authorization and its durable journal, and send enough for the server-side adapter to evaluate. Managed endpoints can misreport evidence. Future verification must account for that trust limitation. The present foundation supplies no production verifier or native evidence.

When the configured verifier confirms the exact outcome, the service issues an in-process verification context with provenance specific to that service instance. A new finalization requires this context and an active lease. The context expires at the earlier of 60 seconds from the database snapshot and the lease expiry observed at that snapshot. The finalizing transaction rechecks current device and credential status, the start acknowledgement, exact authorization and outcome binding, and freshness before committing action, attempt and audit together. An identical authorized retry returns the already recorded terminal result. A conflicting retry cannot replace it. These are application boundaries within trusted backend code.

## Signed authorization and audit

The issuance operation records a SHA-256 digest of the future signed envelope and its expiry. It is an internal transaction boundary. Future delivery must verify the exact envelope identity and fingerprint against the locked action and attempt, bind the current device and credential, and release bytes only after the issuance record commits. Static format checks on the digest and expiry convey no authority to sign or deliver. Signature production and key handling remain with the signing foundation and future delivery integration.

RE-013 signs only trusted `APPROVED` records, while a claim in RE-014 requires `QUEUED`. Future dispatch needs an explicit transaction-authorized signing integration for this persisted queued and reserved identity. It must preserve the original approval and current policy proofs, avoid fabricating an `APPROVED` copy, and keep the v1 wire schema intact. This compatibility boundary remains explicit until delivery is implemented.

Execution audit writes and the associated state changes commit together under existing actor types. Audit metadata carries the attempt UUID, and outcome storage uses fixed server-defined codes. Neither accepts raw command output or arbitrary agent metadata. Credential replacement or revocation freezes stale privileged updates, while independent reconciliation can still mark a potentially delivered attempt uncertain. Attempt IDs and signed authorization alone convey no durable replay protection. Endpoint postconditions, a durable journal, acknowledgement reconciliation, and operational mitigation ownership remain future work.
