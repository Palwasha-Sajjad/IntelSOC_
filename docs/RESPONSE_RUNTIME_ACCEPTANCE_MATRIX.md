# Coordinated cross-platform response acceptance
Baseline: 702fc264d9157fa0dcacf53bd61408c39fe2bd27.
This is a gap register and acceptance checklist, not a statement of completion.

## Shared gates
- [ ] Separate authorized disposable Windows and Linux environments; do not repurpose accepted main identities or erase historical UNKNOWN attempts.
- [ ] Dedicated PostgreSQL, Redis, backend, worker and HTTPS acceptance configuration; real database migration and startup validation.
- [ ] Protected per-role service identities, trust and keys, authenticated IPC, journals and ledgers.
- [ ] Managed service composition; action-specific verifier selection; capability readiness; fail-closed operation.
- [ ] Native evidence independently bound to exact authorized attempt; no simulated evidence accepted as native success.
- [ ] Restart, transport-loss, clock uncertainty and unresolved-history acceptance.
- [ ] Independently verified restoration and persistent recovery for reversible fixture operations.
- [ ] Package and install tests on both platforms; preserve main ingestion, heartbeat and authentication.
- [ ] Private dashboard reflects actual readiness and terminal outcomes; no frontend changes in this branch.
- [ ] Automatic response remains disabled.

## Current evidence
Linux package and observer provisioning regression suite: 48 passing tests at 2a6d437 (operator report).
Disposable scan backend factory: 14 mocked startup tests at 702fc26 (operator report).
Real disposable database startup and new native acceptance not established.
Historical isolated Linux scan success is not current acceptance. Historical Windows scan UNKNOWN must remain visible.

## Action acceptance matrix
Each cell requires native fixture execution and independently verified backend outcome, not only a unit test.

| Action | Linux | Windows | Evidence requirement |
| --- | --- | --- | --- |
| scan_endpoint | Pending | Pending | Protected harmless file, independent scanner completion |
| kill_process | Pending | Pending | Exact disposable process identity and independently observed exit |
| block_ip | Pending | Pending | Authorized fixture, exact ownership and positive independent evidence |
| unblock_ip | Pending | Pending | Verified restoration of the original owned fixture |
| lock_user | Pending | Pending | Disposable account, independent generation and state evidence |
| unlock_user | Pending | Pending | Verified original account generation and restoration |
| sinkhole_domain | Pending | Pending | Dedicated test name and unaffected control lookup |
| unsinkhole_domain | Pending | Pending | Restored baseline and unaffected controls |
| isolate_host | Gated | Gated | Missing platform-native positive owned-drop collector; protected management and recovery |
| unisolate_host | Gated | Gated | Independent restored bidirectional delivery and exact ownership |

See FINAL_RESPONSE_DEPLOYMENT.md and COMMON_RESPONSE_AGENT_ACCEPTANCE.md for authoritative safety and operational boundaries. Do not mark any cell accepted until the actual native outcome, audit and recovery evidence are reviewed.
