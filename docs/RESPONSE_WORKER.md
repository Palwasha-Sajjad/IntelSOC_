# Response lifecycle worker

The worker uses PostgreSQL as the response queue. Each cycle takes separate pages of approved actions, elapsed action deadlines, and elapsed attempt leases. Each category captures its own PostgreSQL time at the start of a sweep. Rows created at or after that cutoff wait for a later sweep, and the same cutoff determines deadline or lease eligibility throughout the sweep. Action pages use the persisted execution deadline and UUID. Attempt pages use creation time and attempt UUID so that lease renewal cannot move an attempt ahead of the cursor. New arrivals cannot extend the sweep. A short page ends it and allows previously deferred records to be reconsidered on the next cycle. The worker keeps only cutoffs and positions in memory. Restarting begins new sweeps from PostgreSQL.

Queueing rechecks the persisted approval, current policy, delegated revision where applicable, target and parameter validity, linked evidence, device status, and deadline under the existing service locks. Agent availability is checked at dispatch. Queueing conveys no authorization to execute. The worker uses no signing key and creates no reservations or authorizations.

Each mutation commits with its audit in an independent transaction. Action expiry closes a queued action and its unissued reservation together. Lease expiry abandons reservations with no issuance and moves dispatched or executing attempts to UNKNOWN. UNKNOWN stays unresolved. Delivery polling, issuance on demand, and uncertainty reconciliation belong to future integrations.

| Environment variable | Default | Bounds |
| --- | ---: | --- |
| RESPONSE_WORKER_BATCH_SIZE | 25 per lane | 1 to 100 |
| RESPONSE_WORKER_POLL_SECONDS | 2 seconds | 0.1 to 300 seconds |
| RESPONSE_WORKER_MAX_BACKOFF_SECONDS | 30 seconds | Poll interval to 300 seconds |

At the defaults the worker attempts up to 75 independent mutations per cycle. Small pages and a two-second pause keep idle load low on a lightweight deployment. Storage failures double the delay up to the configured cap. A clean cycle restores the polling interval. Expected contention and policy denial defer the record. Logs contain aggregate counts.

Future process supervision can run the following command from the backend directory after migrations 001-019 and with the approved PostgreSQL connection environment provisioned.

```powershell
.\.venv\Scripts\python.exe -m app.workers.response_worker
```

The process requires explicit POSTGRES_HOST, POSTGRES_PORT, POSTGRES_DB, POSTGRES_USER, and POSTGRES_PASSWORD environment values. The CLI builds its connection factory from those values. Before startup and each connection, it rejects inherited settings that would supply additional libpq connection parameters, including address and service overrides, service file selectors, authentication settings, and TLS settings. The explicitly supplied host list must contain only nonempty entries. Programmatic construction requires an explicit connection factory, which the worker uses for both discovery and mutations. The caller controls its connection settings. An in-process stop request prevents new transactions. A process interrupt unwinds the current transaction. The supervisor can restart it safely after interruption. Concurrent workers share the existing action and attempt locks, so a losing cycle defers or observes the completed transition without adding a duplicate audit.
