# Verified reversal linkage

The reversal binding has a separate signing domain from the v1 primary
action envelope. It covers each supported reversal pair and identifies the
original action, attempt and authorization digest, independently established
owned effect digest, reversal action and attempt, current credential, journal
and approval. Canonical encoding binds the exact device, target, parameters,
lease and deadline. Verification requires the entire authenticated time
interval to fall within the signed authorization window.

The original primary authorization must come from an authenticated historical
record. A digest submitted by an agent does not establish ownership. The
dispatcher must obtain administrator approval and independent ownership
evidence from trusted records, then check current policy and lease under
the existing transaction boundaries before invoking the signing primitive.

The primitive rejects cross-scope reuse. An explicitly upgraded endpoint
journal commits the first claim for the exact signed reversal and returns no
new instruction for an identical replay. The upgrade retains the original
receipt and is never attempted during startup. Reversal claiming requires
fresh timing, current credential and signature checks, the original signed
journal entry and an independently obtained ownership digest. An uncertain
reversal continues to block new work. The internal grant service rechecks
the administrator session, current approval and policy, exact acknowledged
attempt and independently verified ownership before signing and auditing a
single grant. Existing delivery routes still need to create, dispatch and
acknowledge reversal attempts and link the final observation to backend
completion.
Terminal evidence verification requires a separately pinned observer, exact
reversal authorization bytes, the authoritative acknowledgement timestamp,
and a fresh observation within the signed window.
Do not enable reversal until the backend claim, endpoint claim and
independent terminal observation share the same committed binding.

For the IP pair, read-only normalization covers Windows ActiveStore rule
and filter data and an isolated Linux nftables table. Exact native matches
are one input to an independent observation. They do not prove the live
traffic postcondition or authorize writes. Effective packet checks,
management connectivity and timed restoration are isolated acceptance
requirements on each OS.

Native command preparation generates two exact, locally owned NetSecurity
rules or a single nftables JSON transaction. Removal requires exact matches
from both Windows policy stores or exact Linux rule handles from the
dedicated table. The plans do not execute commands. Native change dispatch
needs a protected mutation service, a fresh ownership read at the native
boundary, and restart-safe enforcement of the mitigation expiry.
