# Response Agent communication

Use the device-bound Response Agent bearer credential over the endpoint gateway. Operator sessions and ingestion keys use separate authentication. Request bodies are JSON limited to 2048 bytes. Action and attempt identifiers use lowercase canonical UUIDs. Responses carry Cache-Control no-store.

| POST path under /api/v1/response/agent | Body | Success |
| --- | --- | --- |
| /poll | Empty object or an object with a cursor | 200 with the exact canonical signed v1 envelope, or 204 with no body |
| /actions/{action_id}/ack | Object with attempt_id | 200 with attempt_id and state |
| /actions/{action_id}/result | Object with attempt_id and outcome | 200 with attempt_id, state, and outcome_verified |

Poll every five seconds. For a 204 with an X-IntelSOC-Poll-Cursor header, send that value as cursor on the next poll. A 204 without the header ends the scan or indicates the device is busy. Omit cursor on the next poll to start a fresh scan. A poll examines up to 12 queued actions ordered by creation time and UUID. The server records a fixed PostgreSQL clock cutoff in the continuation and excludes actions created at or after it. Every continuation carries that cutoff and the last examined ordering key. Cursor timestamps are canonical UTC microsecond timestamps. The server rejects future cutoffs and positions at or beyond the cutoff. Reusing a cursor resumes the same bounded scan, while omitting it starts over. Clients must follow the returned continuation and reset when it is absent to receive the scan fairness guarantee. The cursor conveys scan position only. The server derives device and credential identity from authentication and rechecks authorization, policy, heartbeat, capability, targets and deadline during issuance.

For each operation, source admission runs before body parsing. The 60-second quotas are 2400 per source and 24 per authenticated credential for poll, and 1200 per source and 60 per credential separately for acknowledgement and result. Polling at five seconds normally uses 12 of the 24 credential requests. The higher source limits leave room for shared gateways and retries. A 429 includes Retry-After. Authentication, quota and signing failures use sanitized responses.

The server reserves and issues only on demand. A PostgreSQL device lock serializes poll issuance even for different actions. Outstanding reservations, dispatched or executing attempts, and UNKNOWN each block additional work for the device. Reservation, issuance and audit commit atomically. A post-commit check revalidates the device and credential and enforces signed expiry before release. The signed lifetime is bounded by 60 seconds, the execution deadline, and the lease. The agent must also verify expiry, address binding, fingerprint, signature, and local protections before using an authorization.

A missing response can mean issuance committed. The database stores only the exact envelope digest and signed expiry, so the server cannot recover lost bytes or issue a replacement. If a committed envelope cannot be released, the API returns 503 with code authorization_committed_unavailable. Issuance does not record network receipt. The worker reconciles expired reservations and marks potentially issued attempts UNKNOWN.

A new acknowledgement must arrive before both the signed expiry and the attempt lease expiry. An identical acknowledged retry returns the recorded state. Acknowledgement records a start report, not a successful outcome. The result codes are postcondition_verified, already_satisfied, execution_failed, and inconclusive. Definitive agent claims stay unresolved unless independently verified by the trusted backend verifier. Production has no such verifier configured. An inconclusive report can transition a live issued attempt to UNKNOWN. The API accepts no verification flag or arbitrary execution output.

The server uses INTELSOC_ACTION_SIGNING_PRIVATE_KEY and INTELSOC_ACTION_SIGNING_PUBLIC_KEY, using the same explicitly configured Ed25519 material as the signing foundation. Polling fails closed if this material or its signing dependencies are unavailable. Ordinary startup and the other agent operations still work without operational signing material. Future agent provisioning must supply a trusted public-key set independently of poll responses.

## Scoped process result confirmation

The disposable process composition can opt in to signed primary completion.
It requires exact action, device and credential scope, a pinned server signer
and a separate pinned process observer. It verifies the process incarnation
and its exit against the original authorization and acknowledged interval.
The agent submits the independent `observer_receipt` and keeps its exact bytes
in the protected journal. Verified state, receipt digest and signed completion
commit together. The result response carries `X-IntelSOC-Primary-Completion`.

After a lost response, the same authenticated endpoint can resend the exact
receipt with `observer_confirmation_only: true`. This retrieves an existing
commit and never finalizes an uncommitted or uncertain attempt. The endpoint
validates the signature against the attempt and stored receipt before closing
the local record. The existing scan result contract continues to use its
separate observer verification path. Deployment must configure a protected
process observer and an authorized fixture before enabling process execution.

## Disposable account and domain result confirmation

`live_restriction` composes signed result processing for one manual `lock_user`
or `sinkhole_domain` action and one action, device and credential scope.
Configure a separate observer key and a protected source for the exact signed
authorization bytes. Evidence requires a baseline captured before acknowledgement,
a fresh observed restriction, the exact target and owner attempt, and unchanged
protected controls. The `.test` domain profile requires independently resolved
IPv4 and IPv6 loopback results after the change.

For `unlock_user` and `unsinkhole_domain`, the protected observer verifies the
primary receipt against the exact signed server completion. It compares
current ownership with the original observation and signs restoration only
when the target returns to its observed baseline. A disabled account alone
does not establish ownership. Its collector must track the exact native
change generation so a later unrelated disablement cannot authorize unlock.

These contracts are available for isolated composition. Deployment still
requires protected capture and actuator peers, durable ownership and expiry
recovery, and controlled Windows and Linux native acceptance.

The repository Caddyfile exposes these three exact POST operations on the endpoint listener with a 2048-byte limit. Enrollment and heartbeat keep their existing routes. Operator and agent administration stay on the private dashboard listener. A future deployment-kit update must add equivalent allowlists and limits and provision the trusted public keys. Actual delivery recovery, native execution and postcondition verification remain deferred.
