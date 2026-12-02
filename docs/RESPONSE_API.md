# Response operator API

Base path `/api/v1/response`. Use the existing dashboard session cookie. Send the configured dashboard `Origin` on POST and PATCH. Viewer sessions have no response access. Action reads and mutations use server-side operator identity and the current database role.

| Method and path | Access | Request and successful response |
| --- | --- | --- |
| `GET /actions` | Analyst or administrator | Optional `limit`, `offset`, `state`, `device_id`, and `action_type`. Returns an array of action summaries, newest first, with action ID as the tie-breaker. |
| `GET /actions/{action_id}` | Analyst or administrator | UUID path parameter. Returns one action summary. |
| `GET /actions/{action_id}/attempts` | Administrator | Optional `limit` and `offset`. Returns attempts for an existing action, newest first with attempt ID descending as the tie-breaker. |
| `GET /actions/{action_id}/attempts/{attempt_id}/reviews` | Administrator | Paginated evidence-review history for the exact attempt, newest first with review ID descending as the tie-breaker. |
| `POST /actions/{action_id}/attempts/{attempt_id}/reviews` | Administrator | Records an operator review for an `UNKNOWN` attempt. Requires the dashboard origin and one UUIDv4 `Idempotency-Key`. Returns the new or previously recorded review. |
| `POST /actions/{action_id}/attempts/{attempt_id}/reversal` | Current administrator | Requests a signed reversal of the exact verified original attempt. Body is `{"reason":"…"}`. Returns a sanitized `201` offer summary when an independent, explicitly configured reversal exchange accepts the request. |
| `POST /actions` | Analyst or administrator | One `Idempotency-Key` header and a creation body. Returns the created action or the existing action on an identical authorized retry. |
| `POST /actions/{action_id}/approve` | Administrator or eligible delegated analyst | Body with `reason`. Returns the action after the committed decision. |
| `POST /actions/{action_id}/reject` | Administrator or eligible delegated analyst | Body with `reason`. Returns the action after the committed decision. |
| `POST /actions/{action_id}/cancel` | Administrator or eligible owning analyst | Body with `reason`. Returns the cancelled action. |
| `GET /policies` | Administrator | Returns `revision`, `recovery_required`, and `settings`. A malformed policy returns its revision with `recovery_required: true` and `settings: null`. |
| `PATCH /policies` | Administrator | Body with integer `expected_revision`, `reason`, and the complete `settings` object from the policy contract. Returns the updated revision and settings. |
| `GET /audit` | Administrator | Optional `scope` (`actions` or `policies`, default `actions`), `limit`, and `offset`. Action scope accepts optional `action_id` and `attempt_id` scoped to that action. Returns `{scope, items}`, ordered oldest first with audit ID as the tie-breaker. |

## Execution attempt history

Use `GET /actions/{action_id}/attempts` to read action, attempt and device IDs, recorded state, and creation, update, lease, dispatch, signed authorization expiry, acknowledgement and completion timestamps. Null timestamps indicate absent records. An existing action with no attempts returns an empty array. For `UNKNOWN` attempts, `uncertainty_reason` is the persisted `inconclusive` or `lease_expired` code. Other states return null for that field. An acknowledgement records an agent report of start. It provides no independent outcome verification.

Use `GET /audit?scope=actions&action_id=<action_uuid>&attempt_id=<attempt_uuid>` to read events for an exact attempt using existing audit pagination. Only audit rows explicitly linked to both identifiers are returned. Include `action_id` when supplying `attempt_id`. A missing action returns `404 action_not_found`. A missing attempt or an attempt belonging to another action returns `404 attempt_not_found`. Audit rows without attempt metadata remain available in the action-level view.

Both reads require an active administrator. The responses omit credentials, owner identifiers, signed envelopes and their digests, target parameters, free-text reasons, and raw audit metadata. Review does not change response state or release unresolved attempts. Normal session validation still applies.

For the same private GET route, clients may opt in with `include_adjudication=true`. Each attempt then has a `historical_adjudication` object, or `null` if no decision exists. The default and `false` retain the existing response shape. The object provides the stored conclusion, decision and reviewer IDs, opaque source ID, verifier and policy versions, and observation, verification and decision timestamps. Its `source` is `independently_verified`. The original attempt state and uncertainty reason remain separate. Evidence and authorization digests, request IDs, and raw evidence are excluded. The opt-in read rechecks the administrator's active session in the read transaction.

Inside a historical adjudication, `verified_dispute` contains the independently verified contradictory conclusion, dispute and reviewer IDs, opaque source ID, verifier and policy versions, and observation, verification and decision timestamps. `null` means no verified dispute is stored. The original conclusion remains visible, and the execution state and operator-reported reviews remain separate. The dispute projection omits digests, request IDs and raw evidence.

## Administrative evidence reviews

Submit `disposition` (`recorded`, `insufficient`, or `conflicting`) and `evidence_reference` (an opaque UUIDv4 from the operator's evidence records). Submission stores the reference as provided by the operator. The server neither dereferences it nor verifies evidence. The contract accepts no raw evidence, notes, targets, credentials, or external addresses.

A review response contains the review, action, attempt and reviewer IDs, the server timestamp, disposition, evidence reference and `source: "operator_reported"`. The review ID is also the audit ID of the corresponding `execution_review_recorded` event in the attempt-filtered audit stream. The audit event excludes the evidence reference and the idempotency key. Both the review and audit commit together.

The idempotency key is scoped to the reviewer and attempt. Both the first successful submission and an identical replay return `200`. A different payload with the same key returns `409 idempotency_conflict`. A new key may append a separate review. A new review on an attempt whose action and attempt states are not both `UNKNOWN` returns `409 response_conflict`. Review history stays readable if the attempt later changes state. Unknown or mismatched action or attempt IDs return `404`. Reviews preserve the original outcome, acknowledgement and lease and leave the unresolved-work barrier in place.

## Operator reversal submission

`POST /actions/{action_id}/attempts/{attempt_id}/reversal` is an explicit administrator action
against the exact attempt of an independently verified primary mitigation. It maps `block_ip`,
`lock_user`, `isolate_host` and `sinkhole_domain` to their existing signed reversal types. The
backend derives the target, scope, credential, journal, and expiry from the original and the
configured protected ownership provider. The request contains only a `reason`.

The `201` body has `action_id`, `attempt_id`, `original_action_id`, `original_attempt_id`,
`action_type`, `state: "DISPATCHED"`, and `offer_expires_at`. This state records that a signed
offer was committed. Agent acknowledgement, durable claim and independently verified restoration
are separate steps. Use the existing action, attempt and audit reads for progress. The browser
receives no signed offer, ownership digest, endpoint credential, or journal identifier.

An operator submission is an explicit approval by a current administrator under the existing
reversal exchange. The exchange independently verifies fresh ownership, policy, an active
credential, and an authenticated heartbeat, and rejects unresolved work or a duplicate
reversal. A duplicate receives `409 response_conflict`. On an uncertain response, refresh
action and attempt history before taking any further action. The default deployment returns
`403 reversal_unavailable`. An isolated deployment must configure `operator_actions` and a
protected `operator_scope_reader` only for independently accepted action pairs. The private
Caddy route accepts only POST and limits the request to 24 KB.

The catalog includes host isolation and restoration. Isolation refuses execution
reservation and issuance. Restoration refuses an offer or claim grant until the
native recovery path is implemented and accepted.

## Action request and response

Creation requires `device_id`, `action_type`, `parameters`, `reason`, and an ISO timestamp `execution_deadline` that includes a time zone. It accepts optional UUIDs `incident_id` and `alert_id`, integer `mitigation_duration_seconds`, and Boolean `directly_authorized` (default `false`). An administrator can directly authorize an otherwise eligible request. An analyst can submit a pending request, review only within delegated policy and cannot review their own request. Cancellation retains the service's ownership and undispatched-state rules.

| Primary action | Parameters | Duration |
| --- | --- | --- |
| `block_ip` | `ip` | Required |
| `scan_endpoint` | `profile` | Omitted |
| `kill_process` | `pid`, `started_at`, `executable` | Omitted |
| `lock_user` | `account_id`, `restriction` | Required |
| `isolate_host` | `profile` | Required |
| `sinkhole_domain` | `domain`, `profile` | Required |

Action summaries contain IDs, action type, authorization mode, current execution state, canonical target and parameters, requester, recommendation flag, timestamps and duration. The audit endpoint provides administrative attribution and transitions. Response payloads omit free-text reasons and raw policy or evidence snapshots. Policy audit items report the previous and new revision without policy documents or recovery contents. `limit` defaults to 50 and accepts 1 to 100. `offset` defaults to 0 and accepts 0 to 100,000.

Supply a single case-sensitive idempotency key of 1 to 128 visible ASCII characters on creation. Use a new key for a different request. Creation and authorized replay both return `200 OK`. Approval, rejection and cancellation return `409` when a repeated request conflicts with the current state. Policy replacement compares the submitted revision against the current revision.

## Errors and ingress

Errors from matched response routes use `{"detail":{"code":"?","message":"?"}}`. Sign in again on `401 authentication_required`. `403 forbidden` covers session role, origin and action permissions. `404 action_not_found` is returned for permissible lookups of unavailable actions. Conflicts include `idempotency_conflict`, `policy_revision_conflict`, and `response_conflict`. `422 invalid_request` or `invalid_response_input` indicates validation or a safety restriction. Mutations share a quota of 30 per authenticated operator per minute. `429 rate_limited` includes `Retry-After`, and `503 unavailable` covers storage or limiter failures.

The repository Caddyfile exposes operator routes through the private dashboard listener. The attempt-history route accepts only GET with a hyphenated action UUID on that listener. The backend enforces the administrator requirement. Evidence review GET and POST and reversal POST also require hyphenated action and attempt UUIDs on the private listener. Caddy limits review POST bodies to 2 KB, action and reversal mutation bodies to 24 KB and policy replacement bodies to 32 KB. The endpoint-facing listener retains its telemetry and enrollment allowlist. Automatic response stays disabled. Recommendation creation, queueing, expiry and dispatch remain service operations. Deployment wiring must supply trusted scanner capabilities before enabling delegated scan approval.
