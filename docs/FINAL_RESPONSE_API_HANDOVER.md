# IntelSOC Response API handover for React

Use relative URLs on the private authenticated dashboard origin. Set `credentials: "same-origin"` for fetch. Browser requests use the existing session cookie and the configured dashboard Origin for mutations. Never call endpoint-agent routes from React or move operator routes to the public gateway. The backend checks the current role and session.

## Route contract

All paths below are relative to `/api/v1/response`.

| Method and path | Role and contract |
|---|---|
| `GET /actions` | Analyst or administrator. Optional `limit`, `offset`, `state`, `device_id`, `action_type`. Action summaries, newest first. |
| `GET /actions/{action_id}` | Analyst or administrator. One action summary. |
| `POST /actions` | Analyst or administrator. Primary requests only. Supply the request body below and one `Idempotency-Key`. Returns the action on creation or identical authorized replay, HTTP 200. |
| `POST /actions/{action_id}/approve`, `/reject` | Administrator or policy-eligible delegated analyst. Body `{"reason":"…"}`. An analyst cannot decide their own request. |
| `POST /actions/{action_id}/cancel` | Administrator or eligible owning analyst. Same reason shape. Server permits cancellation only from supported undispatched states. |
| `GET /actions/{action_id}/attempts` | Administrator. Paginated, most recent first. Optional `include_adjudication=true` and `include_reversal=true` for the respective projections. Use `attempt_id`, state, lease, dispatch, acknowledgement and completion timestamps. |
| `GET /actions/{action_id}/attempts/{attempt_id}/reviews` | Administrator. Paginated, most recent first. |
| `POST /actions/{action_id}/attempts/{attempt_id}/reviews` | Administrator. UNKNOWN review only, with a UUIDv4 `Idempotency-Key`, `disposition` of `recorded`, `insufficient` or `conflicting`, and UUIDv4 `evidence_reference`. Response `source: "operator_reported"`. Review does not release unresolved work. |
| `POST /actions/{action_id}/attempts/{attempt_id}/reversal` | Administrator. Exact verified original attempt. Body with `reason` only. On success HTTP 201 with reversal action and attempt IDs, original action and attempt IDs, reversal action type, `state: "DISPATCHED"` and `offer_expires_at`. Error `403 reversal_unavailable` when the exchange is unwired. |
| `GET /agent-admin/devices/{device_id}` | Administrator. `agent_status` has `availability`, `credential_status`, heartbeat timestamps, `platform`, versions and `reported_capabilities`. Credential and enrollment histories contain sanitized metadata. Keep provisioning controls separate from dispatch. |
| `GET /audit` | Administrator. `scope=actions` (default) or `scope=policies`, `limit`, `offset`. For an attempt include both `action_id` and `attempt_id`. Returns `{scope, items}`, oldest first. |
| `GET /policies`, `PATCH /policies` | Administrator. Read `revision`, `settings`, `recovery_required`. PATCH expects `expected_revision`, `reason` and the complete settings. Keep automatic response disabled. |

Default page size is 50, max 100. Offset is 0–100,000. For full projections and error behavior, use the running backend's trusted OpenAPI schema and [Response API documentation](RESPONSE_API.md).

## Submit and approve a primary action

All request fields are strict. Submit `device_id`, `action_type`, `parameters`, `reason`, and a future timezone-aware ISO `execution_deadline`. Optional fields are `incident_id`, `alert_id`, `mitigation_duration_seconds`, and `directly_authorized` (false by default). Use separate approval for acceptance. The backend derives canonical targets and applies current policy.

| Type | Parameters |
|---|---|
| `block_ip` | `ip` as an IPv4 or IPv6 address; positive mitigation duration required |
| `kill_process` | Integer `pid`, timezone-aware ISO `started_at`, exact `executable`; omit duration |
| `lock_user` | Canonical `account_id`, configured `restriction`; positive duration required |
| `isolate_host` | Configured `profile`; positive duration required; dispatch gated |
| `sinkhole_domain` | Canonical `domain`, configured `profile`; positive duration required |
| `scan_endpoint` | Configured `profile`; omit duration |

Send one visible-ASCII idempotency key of 1–128 characters. Generate one key per user intent and keep it with the exact serialized body for retry. A new request body requires a new key. On approve, reject, cancel or reversal response loss, refresh history before offering a second submission.

Illustrative body for a disposable protected fixture. Supply the authorized device, a current deadline and a profile configured on that device.

```json
{
  "device_id": "11111111-1111-4111-8111-111111111111",
  "action_type": "scan_endpoint",
  "parameters": {"profile": "acceptance-fixture"},
  "reason": "Approved disposable protected-file acceptance",
  "execution_deadline": "2030-01-01T11:02:00Z",
  "directly_authorized": false
}
```

Example response excerpt showing a pending request.

```json
{
  "action_id": "22222222-2222-4222-8222-222222222222",
  "device_id": "11111111-1111-4111-8111-111111111111",
  "action_type": "scan_endpoint",
  "authorization_mode": "approval_based",
  "execution_state": "PENDING_APPROVAL",
  "mitigation_duration_seconds": null
}
```

Reversal submission maps original `block_ip` to `unblock_ip`, `lock_user` to `unlock_user`, `isolate_host` to `unisolate_host` and `sinkhole_domain` to `unsinkhole_domain`. Send only an operator reason such as `{"reason":"Restore the accepted disposable mitigation"}`. The server derives the target and independently checks ownership, policy and readiness. Neither the operator nor React sends an ownership token. No reversal exists for scan or process termination.

## State, buttons and polling

`PENDING_APPROVAL → APPROVED → QUEUED → DISPATCHED → EXECUTING` are progress states. Terminal action states are `SUCCEEDED`, `NO_OP`, `FAILED`, `REJECTED`, `CANCELLED`, `EXPIRED` and `UNKNOWN`. Treat UNKNOWN as unresolved; keep the history visible and disable retries. Attempt-only states also include `RESERVED` and `ABANDONED`. A signed acknowledgement records start and an accepted reversal offer records dispatch. Neither establishes native completion. Display the backend terminal status separately from historical adjudication, verified dispute or operator review.

Disable primary buttons unless the current role, device status, advertised capability, policy and deployment acceptance all permit it. In particular, an online heartbeat with an empty capability list offers no native actions. Keep reversal disabled unless the operator is an administrator, the pair is enabled in the exchange, and the exact verified original mitigation is eligible. Bring the current backend error back to the user, since the server rechecks all conditions. Host isolation and restoration are gated. Never infer readiness from catalog membership.

Poll visible active action details every 3–5 seconds with one request in flight, less frequently for overview or audit. Refresh on tab focus and after a mutation. Stop active execution polling on terminal status and handle `429` via `Retry-After`. This is client guidance; the server controls heartbeat, approval, signed lifetime and leases.

Matched errors use `{"detail":{"code":"…","message":"…"}}`. Handle `401 authentication_required` by requiring login, `403 forbidden` or `reversal_unavailable` by disabling the operation, `404 action_not_found` or `attempt_not_found` by refreshing the selection, `409 response_conflict` or `idempotency_conflict` by refreshing state, and `422 invalid_request` or `invalid_response_input` by fixing the request. Apply bounded read retry for `503 unavailable`. The public gateway may intentionally return a plain 404 for private routes.
