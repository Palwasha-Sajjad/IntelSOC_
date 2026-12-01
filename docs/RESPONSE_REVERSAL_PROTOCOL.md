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

An explicitly composed exchange can deliver a reversal through the existing
agent poll, acknowledgement and result routes for a single pinned device.
The backend checks the current administrator session, policy, approval, exact
original mitigation and current agent identity. The poll yields a signed
offer. Acknowledgement requires the exact offer digest and fresh separately
signed ownership evidence before it atomically records acknowledgement and
issues the sole claim authorization. An offer cannot authorize a local
claim. Retransmitting an acknowledged offer can return the identical grant
while the scope is still live. The legacy acknowledgement and finalization
paths reject reversal attempts.

Migration 023 records the offer, immutable original authorization digest,
grant and signed terminal confirmation. The terminal outcome requires a
receipt from the independently pinned observer. Its signature covers the
exact grant digest, the authoritative acknowledgement time and a fresh
observation inside the grant window. The backend returns the stored signed
confirmation only after committing the terminal result and audit event.

Journal schema 2 remains the default. Explicit version 3 upgrades retain
their existing reversal claim behavior. Version 4 adds signed completion
history while preserving the original receipts and every earlier claim.
Neither upgrade runs automatically at startup. A terminal response without
the signed backend confirmation leaves the reversal unresolved. The same
confirmation cannot close another attempt or remove an unrelated historical
barrier. The managed reversal candidate requires version 4, authenticated
timing and a separate observer pin before polling.

The default application and launchers leave the exchange and native
reversal runtime disabled. A protected ownership provider, native actuator
and independent effect observer must be present before enabling the
candidate for any of the four supported rollback types.

For the IP pair, read-only normalization covers Windows ActiveStore rule
and PersistentStore rule and filter data and an isolated Linux nftables
table. The effect verifier requires both exact native readback and recent
inbound and outbound packet dispositions correlated to the authorization
digest and exact target. It also requires independent confirmation that
the management path remains reachable. Packet timeouts alone are
insufficient. A controlled packet source on each OS is still required.

Native command preparation generates two exact, locally owned NetSecurity
rules or a single nftables JSON transaction. Removal requires exact matches
from both Windows policy stores or exact Linux rule handles from the
dedicated table. The expiry planner derives its upper deadline from the
signed issuance time plus the mitigation duration. After a process
restart it can use the original durable claim, a fresh authenticated time
interval and a fresh native inventory to prepare the same exact cleanup.
An ambiguous or partial inventory requires explicit review. Native change
dispatch and timed enforcement still need a protected actuator and
supervisor. The plans and verifier perform no firewall writes.
