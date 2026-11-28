# Read-only historical record comparison

`app.response.reconciliation.compare_history` compares snapshots for one
action, attempt and device. It uses the exact historical credential identity,
the canonical signed-envelope SHA-256 digest and the signed expiry on both
sides. The expected endpoint binding is the device, HTTPS origin and journal
instance. The journal projection carries at most seven ordered events and
omits the envelope, credential secret and action parameters. Stored verified
adjudications and their disputes are separate facts, with linked record IDs,
conclusions, verification source IDs and verification times.

## Comparison results

- **Compatible** indicates that the supplied records agree on comparable facts.
  **Compatible uncertain** covers incomplete acknowledgement, interrupted
  processing, unverified local outcomes, disputed conclusions or capture concerns.
- **Missing record** indicates a confirmed absence for the requested identity.
  **Unavailable record** covers unavailable, unreadable or inconsistent sources.
  The result retains the exact availability of each source. An unreadable
  journal can omit its observed identity. Confirmed absence requires an
  observed journal identity.
- **Identity mismatch** covers different action, attempt, device or historical
  credential identities and a journal outside the expected origin or instance.
  **Authorization mismatch** covers a digest or signed expiry that disagrees
  after the historical identity has been matched.
- **Contradictory observations** identifies acknowledgement histories that
  disagree given the capture order. A pending local acknowledgement and a
  committed server acknowledgement can coexist after a lost response. An
  unverified local outcome can coexist with an unresolved server attempt.
- **Stale snapshot** covers a capture outside the supplied age window or
  records dated after their claimed capture. **Restoration concern** flags a
  backwards capture or loss or divergence of history relative to a supplied,
  controlled baseline for the same journal and attempt. **Unverified
  provenance** explicitly marks an endpoint capture without controlled provenance.

Findings have a stable order and can coexist. Comparison uses an explicit
reference time and age limit. Timestamp comparisons use UTC instants.
Snapshot validation rejects timezone-naive timestamps and server attempt
fields that violate the historical state or time constraints in migration 019.
A valid unresolved attempt may have no acknowledgement.
Capture ordering depends on comparable clocks.
Controlled capture describes the inputs and offers no independent proof of
observations. A restored journal can retain its instance and signed digest.
An optional prior capture can identify regression, while detection of other
restores depends on evidence external to the journal.

## Read-only scope

The comparator works on immutable, bounded inputs in memory. It opens neither
database and invokes no journal recovery or current authorization validation.
The historical credential and signed expiry identify the record at issuance.
Neither matching records nor missing records establish an execution outcome.
Verified historical conclusions remain separate from the original attempt,
and a dispute remains separate from the original conclusion.

The PostgreSQL and SQLite regression fixtures capture disposable rows with
read-only queries. Controlled operational capture would require an
authenticated source and a trustworthy way to establish capture time,
consistency and continuity across restarts. A journal that cannot be read
safely without recovery is represented as unavailable or unreadable. Future
state-changing reconciliation would require independent outcome evidence and
separate authorization. Existing server and endpoint unresolved-work
protections remain in effect.
