# Endpoint Response Agent foundation

The `backend/app/endpoint_agent` package is independent of Fluent Bit and shares the repository's Python import root. It uses Python 3.11 or later, the existing HTTPX 0.28.1, Cryptography 50.0.2, PyNaCl 1.6.2, and Pydantic 2 runtime (verified with 2.14.2), plus their declared dependencies. It requires no backend server, database or ML package. Future endpoint bundles should include the shared `app/response/action_protocol.py`, `agent_wire.py`, `agent_state.py`, and `domain.py` modules and their package initializers. The server signing modules stay on the backend.

## Configuration and startup

From `backend`, run `python -m app.endpoint_agent` to validate local configuration. Required process environment variables share the `INTELSOC_RESPONSE_` prefix:

- `URL` gives the HTTPS origin and optional port. Paths, user information, query strings and fragments are rejected.
- `DEVICE_ID` gives the registered canonical nonzero UUID.
- `CA_FILE` gives the absolute path to an administrator-provisioned regular PEM file on a local filesystem.
- `TRUSTED_KEYS` is a JSON map of key IDs to independently provisioned Ed25519 public keys.
- `CREDENTIAL` supplies the separately provisioned Response Agent bearer credential. A trusted supervisor injects it for the lifetime of the process. Keep it out of checked-in configuration, command-line arguments and logs.

Optional variables use the same prefix. Defaults are `AGENT_VERSION=0.1.0`, `PROTOCOL_VERSION=1`, `POLL_INTERVAL=5`, `HEARTBEAT_INTERVAL=30`, `CONNECT_TIMEOUT=5`, `REQUEST_TIMEOUT=10`, and `MAX_BACKOFF=120`. Intervals are in seconds. `--heartbeat` explicitly starts the heartbeat-only loop. A 401 or 403 stops the loop as soon as the status arrives. The agent closes the response without reading or decoding its body. Other failures back off within the configured cap and honor valid Retry-After seconds or dates within that cap. Shutdown interrupts the wait and gives in-flight HTTPS requests their bounded time to finish.

The client and production transport must share the same normalized HTTPS origin, CA path and timeouts. A mismatch is rejected before sending credentials or an enrollment token. The transport uses the provisioned CA bundle, hostname validation and TLS 1.2 or later. It ignores ambient proxy configuration and follows no redirects. Requests are capped at 2,000 bytes and enrollment and heartbeat responses at 2,048 bytes. The production transport permits only enrollment and heartbeat. Windows and Linux heartbeats advertise an empty capability list.

The CA path must use real directories and a regular file. Windows UNC and device namespace paths, mapped network drives, and substituted drive aliases are rejected. The file check rejects symlinks and Windows reparse points in the path. Provision the bundle on a trusted local volume and protect it and its parent directories from modification. These checks assume administrator-controlled mount and drive mappings and a stable path between inspection and TLS loading. They do not identify remote Linux mounts, administrator-managed volume backing or concurrent filesystem redirection.

## Enrollment and verification boundaries

Enrollment is a separate one-shot exchange requiring a trusted `SecureCredentialStore` with an atomic initial write. The supplied CLI has neither an enrollment command nor a platform credential store. The enrollment client rejects an existing local credential and verifies the returned device and credential identities. An ambiguous exchange or storage failure requires administrator reconciliation before another token is used. Future provisioning must use Windows Credential Manager, DPAPI-backed storage or an equivalently restricted provisioner on Windows, and managed service credentials or a restricted secret store on Linux. Provision the CA and trusted Ed25519 keys independently of server responses.

Injected synthetic transports exercise cursor paging and reset after credential changes, and verify exact v1 bytes with the same verifier as the backend. The production transport rejects poll requests. The runtime schedules heartbeats only. Verified envelopes establish authenticity, binding and expiry. Replay protection and durable receipt require the future execution journal. Native execution, successful acknowledgement, result reporting and platform secure-storage integration remain deferred.
