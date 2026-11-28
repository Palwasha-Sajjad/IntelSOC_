# Synthetic endpoint lifecycle

RE-021 provides an opt-in software test component. The module is separate from the endpoint CLI, heartbeat runtime and HTTPS transport. It requires a provisioned disposable journal and explicitly supplied inert adapters. It has no default handler registry, network adapters or native handlers.

## Lifecycle contract

A synthetic delivery carries the exact canonical envelope and fixture-supplied action and attempt IDs. The journal verifies the bytes using its existing configured signing trust, credential store and expiry checks. The coordinator correlates the fixture IDs against the journal's stored authorization and complete-envelope SHA-256 digest. It stops on mismatched correlation or duplicate or conflicting receipts. An inert caller can use `AgentClient.poll_delivery()` to obtain the exact response bytes and typed verification result together. The existing `poll()` method retains its parsed authorization return. Both methods share the same polling and cursor validation, and the journal independently verifies the bytes on receipt.

For a registered primary action, the coordinator persists acknowledgement intent before invoking the synthetic acknowledgement adapter. A response must be typed and match the exact action and attempt. Only then can the journal confirm acknowledgement and issue a new reverified claim. The coordinator supplies the complete-envelope digest to `claim_instruction()`. The journal compares that digest inside the claim transaction and returns the immutable IDs, digest and typed instruction after its post-commit verification. The inert handler receives the instruction from that result. It returns an existing bounded local observation code. A saved observation is always local and unverified. This phase stops at OUTCOME_RECORDED and sends no reports.

The coordinator does not retry an invocation. A per-instance lock prevents overlapping processing, and SQLite rejects competing unresolved claims across independent journal connections. A failed journal call can occur after commit. An error, invalid adapter result or interruption stops progression and leaves durable state available for explicit inspection. Run the existing journal recovery only after all processing owners have stopped. It classifies uncertainty without retrying the handler or transmitting an observation.

## Limits and future handoff

The exact-byte and typed-claim interfaces are exercised only with inert fixtures and disposable journals. Correlation lookups are historical. Current eligibility comes from the newly reverified journal claim. The bounded status codes describe local orchestration only. Injected fixtures must be inert and bounded. The coordinator does not sandbox them or provide a hard timeout for arbitrary fixture code.

SQLite durability, journal identity pinning, protected-directory requirements and administrator reconciliation rules remain in the [endpoint execution journal](ENDPOINT_EXECUTION_JOURNAL.md). A local observation does not resolve the journal barrier or constitute an independently verified backend outcome. Production polling, acknowledgement, result reporting, native execution, rollback and automatic response remain disabled.
