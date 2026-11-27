# Response Agent enrollment and credential management

Response Agent enrollment uses the existing registered device UUID and a separate credential. Fluent Bit enrollment and ingestion credentials keep their existing behavior.

## HTTP contract

All paths are relative to `/api/v1/response`. Use a canonical hyphenated UUID in gateway paths.

| Method and path | Authorization | Contract |
| --- | --- | --- |
| `POST /agent-admin/devices/{device_id}/enrollments` | Administrator session and trusted Origin | Send `{}` for a device with no active credential. Send `{"replaces_credential_id":"<current UUID>"}` to authorize replacement of that exact credential. Returns HTTP 201 with `device_id`, `enrollment_id`, `expires_at`, and the one-time `enrollment_token`. |
| `GET /agent-admin/devices/{device_id}` | Administrator session | Returns credential and enrollment metadata, without secrets or verifiers. `limit` applies to each list and defaults to 50, with a range of 1 to 100. `offset` defaults to zero, with a maximum of 100,000. Items are ordered newest first, with UUID as the tie-breaker. |
| `DELETE /agent-admin/devices/{device_id}/enrollments/{enrollment_id}` | Administrator session and trusted Origin | Revokes a pending authorization and returns HTTP 204. |
| `DELETE /agent-admin/devices/{device_id}/credentials/{credential_id}` | Administrator session and trusted Origin | Revokes the named active credential and invalidates its pending replacement authorization. Returns HTTP 204. |
| `POST /agent/enroll` | Device-bound, unexpired enrollment token | Send `device_id` and `enrollment_token` as JSON. Returns HTTP 201 with `device_id`, `credential_id`, `issued_at`, and the one-time `credential`. |

Administrator mutations use the existing operator request quota. Agent enrollment and the internal verification dependency use separate per-identifier and per-source Redis quotas. Enrollment allows 60 requests per source per 60-second window. Every enrollment request that reaches the application route uses the source quota before the body is read, including malformed JSON and missing or invalid fields. After the source check, a JSON object with a correctly formatted enrollment token also uses the token identifier's separate quota of 10 per 60-second window, even when another field fails validation. Requests rejected by the gateway before reaching the backend do not consume either application quota. Verification allows 120 per identifier and 240 per source per 60-second window. A rate denial returns HTTP 429 with `Retry-After`. Limiter outages fail closed with HTTP 503. The source address comes from the ASGI connection context. The endpoint must remain behind a trusted ingress that controls forwarded addresses. Invalid agent authentication returns a generic HTTP 401. Conflicting administrative transitions return HTTP 409. Validation errors exclude submitted secrets, and sensitive responses use `Cache-Control: no-store`.

## Credential format and lifecycle

A credential has the form `isra1.<32 lowercase hex UUID characters>.<43 base64url characters>`. An enrollment token uses `isre1` in the same format. The UUID is an indexed public identifier. The secret has 256 bits of randomness from the established token generator. PostgreSQL holds a SHA-256 verifier of the complete prefixed value. Verification uses a constant-time digest comparison. The digest is not accepted in place of the secret. Database disclosure alone does not supply a usable credential assuming secure randomness. Protect the issuance responses and transport with TLS. A stolen plaintext bearer credential can authenticate until it is revoked or superseded.

Enrollment tokens expire after ten minutes according to the database clock and are single-use. Issuing a replacement token keeps the old credential active until the exchange commits. Once it commits, the old credential is superseded and further authentication with it fails. Revocation may leave a device without an active Response Agent credential until fresh enrollment completes. Enrollment and administration never change Fluent Bit credentials. Audit entries carry UUIDs and lifecycle attribution. The token consumer is recorded as an enrollment actor distinct from a human administrator.

If an enrollment response is lost, inspect the administrator metadata. A consumed token cannot recover plaintext or replay enrollment. Revoke the resulting active credential and authorize fresh enrollment. If the original authorization response is lost before exchange, revoke its pending token and issue a new one.

The agent authentication dependency accepts a single Bearer credential, checks device status and binding (including a device UUID in the route, if present), and returns device and credential UUIDs. Its provenance marker guards application boundaries inside trusted Python and is not a cryptographic sandbox against in-process code. Future privileged transactions must enforce current credential state and require separately verified signed action envelopes. Operational execution and signing remain deferred.

The repository Caddyfile exposes only the exact agent-enrollment POST on the endpoint-facing listener. Agent administration uses the private loopback dashboard listener. The portable telemetry gateway needs the exact enrollment POST allowlist and body limit before it can support Response Agent enrollment. It must not expose administrator routes.
