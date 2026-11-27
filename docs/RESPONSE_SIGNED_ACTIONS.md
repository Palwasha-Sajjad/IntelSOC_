# Signed action authorization v1

RE-013 provides internal Ed25519 signing and verification primitives. Signing an envelope leaves the Response Engine action state unchanged. The network API, PostgreSQL schema, and startup sequence have no signing integration in this batch.

## Key configuration and trust

Use the maintained Ed25519 implementation in the pinned Cryptography package. Load a signing key explicitly with `load_action_signing_key()` when the future trusted caller needs it. Configure `INTELSOC_ACTION_SIGNING_PRIVATE_KEY` as the raw 32-byte Ed25519 private seed in unpadded base64url, and `INTELSOC_ACTION_SIGNING_PUBLIC_KEY` as the independently provisioned raw 32-byte public key in the same encoding. The loader checks canonical encoding and verifies correspondence before returning a key. Missing or invalid material fails closed. Ordinary startup does not read these values or generate a key.

For future provisioning, generate an Ed25519 key pair offline using an approved maintained crypto library or an approved key-management system that can supply the required format. In a controlled provisioning process, Cryptography's `Ed25519PrivateKey.generate()` provides the pair. Export the 32-byte private seed directly into restricted secret storage, and export the derived 32-byte public key over a separately authenticated provisioning channel. Inject the private value from managed secrets into the signing process only. Restrict access to that process and its environment. Keep the seed out of logs, shell history, repository files, deployment artifacts, and database records. RE-013 tests generate ephemeral keys in memory.

The key identifier is the lowercase 64-character SHA-256 hex digest of the raw public key. A verifier receives a locally provisioned `TrustedActionKeys` mapping of identifiers to canonical base64url public keys. It checks map entries against their derived identifiers and selects solely from this map. Public-key provisioning must authenticate both origin and integrity. Any public key attached to an envelope is an unexpected field.

IntelSOC requires canonical compressed Ed25519 points on the curve and in the main subgroup. Identity and small-order points are rejected. Trust-map construction validates each decoded public key through PyNaCl's supported libsodium binding before passing it to Cryptography. A single invalid key rejects the configuration. The backend pins PyNaCl 1.6.2, whose bundled libsodium contains the CVE-2025-69277 subgroup fix. At trust-map loading, a published mixed-order test vector also checks that the underlying library has the corrected behavior. A missing or unpatched validator makes trust configuration fail closed. Cryptography remains the Ed25519 signing and signature verification implementation. [PyNaCl 1.6.2 release notes](https://github.com/pyca/pynacl/blob/1.6.2/CHANGELOG.rst#162-2026-01-01)

For rotation, provision the new verification key through the trusted channel before signing with it. Keep the old verification key only long enough for its existing short-lived authorizations to expire, then remove it. Remove a compromised key from trust immediately and invalidate affected outstanding attempts under the future dispatch policy. A missing, unknown, or removed key is rejected. Signing keys and agent credentials have separate lifecycles. Agent credential rotation cannot substitute for signing-key rotation.

## Envelope schema

The outer JSON object contains exactly `payload` and `signature`. The signature is 64 raw Ed25519 bytes rendered as exactly 86 unpadded base64url characters.

| Payload field | Representation |
| --- | --- |
| `version` | Integer `1` |
| `algorithm` | Exact string `Ed25519` |
| `key_id` | Public-key SHA-256 hex identifier |
| `action_id` | Response action UUID |
| `attempt_id` | Execution-attempt UUID |
| `device_id` | Intended registered device UUID |
| `credential_id` | Intended current agent credential UUID |
| `action_type` | Existing primary Response Engine action identifier |
| `authorization_mode` | `manual` or `approval_based` |
| `target_key` | Existing canonical target identity derived from validated parameters |
| `parameters` | Exact established action-specific object with string and integer values |
| `action_fingerprint` | Lowercase SHA-256 hex binding defined below |
| `issued_at` | Signing timestamp |
| `expires_at` | Exclusive authorization expiry |
| `execution_deadline` | Deadline of the stored action |
| `mitigation_duration_seconds` | Positive bounded integer for a temporary mitigation, or JSON `null` when the action has no duration |

UUIDs are nonzero and use lowercase hyphenated representation. All envelope timestamps use UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ` with exactly six fractional digits. Timestamps inside action parameters retain the existing action-domain representation. The signed parameters preserve the exact validated executable spelling, case, and separators. The domain validates action types, action duration, protected targets, and recognized secret formats. No plaintext agent credential, enrollment token, verifier, or signing key belongs in the payload.

## Signed bytes and action fingerprint

For this IntelSOC format, serialize the JSON object with keys sorted recursively in ascending code-point order and no insignificant whitespace. Use UTF-8 with no byte-order mark or trailing newline. Escape quote and backslash, use the short JSON escapes for backspace, tab, newline, form feed, and carriage return, and use lowercase `\uXXXX` escapes for remaining controls, DEL, and non-ASCII characters. A supplementary character is encoded as its two UTF-16 code-unit escapes. Reject lone surrogate values in action strings. Integers are base-10 without a plus sign or leading zeroes. The parser rejects duplicates at every level, non-finite or floating-point numbers, unexpected fields, and alternate encodings. The whole canonical envelope is limited to 16,384 bytes.

The signature input is the ASCII string `IntelSOC:response-action:v1`, followed by one NUL byte, followed by the canonical JSON bytes of `payload`. The outer signature field does not participate in those bytes. Verification independently requires the expected device and current credential UUIDs before returning typed authorization.

The fingerprint is SHA-256 over the ASCII string `IntelSOC:response-action-fingerprint:v1`, one NUL byte, and the canonical JSON object containing exactly `action_id`, `device_id`, `action_type`, `authorization_mode`, `target_key`, `parameters`, `mitigation_duration_seconds`, and `execution_deadline`. Verification recomputes it. This binding is separate from the persisted request-idempotency digest, which includes request evidence and other creation data.

## Validity and future dispatch

The signer accepts a trusted server-side action record in `APPROVED` with a supported primary action and non-automatic mode. This in-process type and state check complements the existing authorization service. It relies on the caller for provenance and the live transactional decision. Heartbeats, capabilities, authentication, and advisory AI scores convey no signing authority.

Authorization must last more than zero and at most 60 seconds, ending at or before the action deadline. Verification allows an issue time up to five seconds ahead of the verifier's clock, inclusive. At the expiry instant or later, verification fails without a grace period. The maximum early acceptance plus lifetime is 65 seconds by the verifier clock. Authorization lifetime, execution deadline, and mitigation TTL govern different decisions.

Future dispatch must transactionally revalidate the active registered device, current bound credential, authorized action state, current trusted policy and protected targets, live deadline, and the attempt's action/device/credential ownership. Reported capabilities establish technical compatibility only. Endpoint code must independently enforce local policy, supported action and platform, protected targets, and live target identity before acting.

An otherwise valid signature can be replayed during its authorization window. Future agents need a durable execution journal and attempt ownership, idempotent retries, and acknowledgement reconciliation. RE-013 does not implement that journal, signing-key discovery, polling, dispatch, or execution.
