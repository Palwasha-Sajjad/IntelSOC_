# Isolated Linux scan pilot result

On 2026-11-30 the manually approved `pilot-file` ClamAV scan reached `SUCCEEDED` in the isolated lab. The backend accepted the pinned observer's independent receipt and recorded `postcondition_verified` before the signed authorization and lease expired. Automatic response remained disabled.

| Record | Verified value |
| --- | --- |
| Successor action | `838eec3c-0090-4629-90de-5531446ed394` |
| Attempt | `4d2ff129-23c0-48d8-8dec-58331ac2181b` |
| Authorization SHA-256 | `f32ae3f105ad206f05fd53bc6a9f68fa431e0d3b25a66847ac2388959946aa3b` |
| Fixture | `/opt/intelsoc-scan-pilot/fixture.txt` |
| Expected fixture SHA-256 | `e36ca1e76a978296600346c18fedd5812fd6ff2b34b4a6d7130e20abbc716081` |
| Dispatch time | `2026-11-30T12:33:37.783785Z` |
| Backend acknowledgement | `2026-11-30T12:33:38.441965Z` |
| Backend verified completion | `2026-11-30T12:33:47.426064Z` |
| Endpoint journal state | `REPORTED` |

The observer ran the fixed ClamAV command. Before signing, it required the pinned fixture hash before and after execution, exit status zero, no stderr, the expected fixture's `OK` line, one scanned file, and zero infected files. The backend verified the signature, attempt identity, exact authorization digest, fixture hash, chronology, lease, and receipt freshness before finalizing. The audit records `created`, `approved`, `queued`, `execution_reserved`, `execution_issued`, `execution_acknowledged`, and `execution_outcome` in order. Raw scanner output and detached completion receipt bytes were not retained in PostgreSQL.

The journal records `EFFECT_UNVERIFIED` before delivery. This is the endpoint's local observation and stays in history. `REPORTED` marks delivery, while the pilot's `verified_reported` result requires an authenticated backend response with `SUCCEEDED` and `outcome_verified=true` for the same attempt. PostgreSQL holds the authoritative verified outcome.

The original action `8e4a30b6-6ff2-4ff8-ac4d-e19506b1a22b` and attempt `0bb7f467-94f5-4928-9d20-d594c0cea903` remain `UNKNOWN` with `lease_expired` and no completion timestamp. The evidence review `af97ac2a-7715-4143-b43a-d9d1250d4e8c` and one `execution_scan_release_authorized` event retained the narrow scope. The grant binds the old attempt and original journal to the one successor action. The successor has one attempt and reached terminal success, so the grant cannot produce another issuance. The original claim marker and journal history were preserved. The signed grant and quiescence observation are retained in the protected lab directory.

The Windows Defender adapter remains separate from live execution. Windows requires an independently verified completion record for the exact Windows attempt and protected fixture before the backend can finalize it.
