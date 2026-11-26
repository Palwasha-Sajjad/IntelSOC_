# Response operator API

Base path `/api/v1/response`. Use the existing dashboard session cookie. Send the configured dashboard `Origin` on POST and PATCH. Viewer sessions have no response access. Action reads and mutations use server-side operator identity and the current database role.

| Method and path | Access | Request and successful response |
| --- | --- | --- |
| `GET /actions` | Analyst or administrator | Optional `limit`, `offset`, `state`, `device_id`, and `action_type`. Returns an array of action summaries, newest first, with action ID as the tie-breaker. |
| `GET /actions/{action_id}` | Analyst or administrator | UUID path parameter. Returns one action summary. |
| `POST /actions` | Analyst or administrator | One `Idempotency-Key` header and a creation body. Returns the created action or the existing action on an identical authorized retry. |
| `POST /actions/{action_id}/approve` | Administrator or eligible delegated analyst | Body with `reason`. Returns the action after the committed decision. |
| `POST /actions/{action_id}/reject` | Administrator or eligible delegated analyst | Body with `reason`. Returns the action after the committed decision. |
| `POST /actions/{action_id}/cancel` | Administrator or eligible owning analyst | Body with `reason`. Returns the cancelled action. |
| `GET /policies` | Administrator | Returns `revision`, `recovery_required`, and `settings`. A malformed policy returns its revision with `recovery_required: true` and `settings: null`. |
| `PATCH /policies` | Administrator | Body with integer `expected_revision`, `reason`, and the complete `settings` object from the policy contract. Returns the updated revision and settings. |
| `GET /audit` | Administrator | Optional `scope` (`actions` or `policies`, default `actions`), `limit`, and `offset`. Action scope accepts optional `action_id`. Returns `{scope, items}`, ordered oldest first with audit ID as the tie-breaker. |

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

The repository Caddyfile permits these routes only on the private dashboard listener. It limits action mutation bodies to 24 KB and policy replacement bodies to 32 KB. The endpoint-facing listener retains its telemetry and enrollment allowlist. Automatic response stays disabled. Recommendation creation, queueing, expiry, dispatch and rollback are internal or deferred operations. Deployment wiring must supply trusted scanner capabilities before enabling delegated scan approval.
