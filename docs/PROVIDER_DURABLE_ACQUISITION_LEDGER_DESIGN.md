# Durable Provider Acquisition Ledger Design V0.1

## Status

Design only. No migration, SQLite repository, transport integration, DNS lookup, TLS handshake, HTTP client or source download is implemented by this document.

The repository currently has schema migrations through version 012. The existing migration runner applies each version atomically and records a SHA-256 checksum. SQLite stores are Core-owned and use caller-owned connections. This design proposes migration 013 and a dedicated repository; it does not change existing tables.

## Security objective

A future source acquisition must not perform any external side effect until a durable acquisition intent and its metadata-only audit event have committed successfully. The intent must be bound to the exact endpoint identity, trust snapshot revisions, evidence digest, source locator, request plan, expected source digest and media type.

The acquisition is a read-only GET/HEAD source retrieval. A crash after the request may have reached the remote endpoint but before its response is committed is treated as uncertain. JARVIS must not automatically retry that intent.

## Proposed schema

### provider_acquisition_intents

One row per unique attempt:
- request_id primary key and idempotency_key unique.
- Provider/endpoint IDs and revisions.
- Endpoint identity digest and endpoint trust snapshot revision.
- Evidence ID/revision/digest and evidence trust snapshot revision.
- Source locator digest and request-plan digest.
- Expected source SHA-256, expected media type and GET/HEAD method.
- Created/finished timestamps.
- State: reserved, completed, failed, cancelled, or interrupted.
- Terminal outcome and optional exact artifact digest/size.

No URL, source text, response body, credentials, prompt, exception text, TLS certificate bytes or user content is stored.

Identity/binding columns are immutable. A row can transition only once from reserved to one terminal state. Terminal rows cannot be updated or deleted.

### provider_acquisition_events

Append-only metadata audit:
- Event ID and request ID.
- Event type: intent_reserved or one terminal event.
- Timestamp and stable outcome code.
- Optional artifact digest and byte size only for accepted response.

Events cannot be updated or deleted. A unique (request_id, event_type) constraint prevents duplicate reservation/terminal events.

## Transaction protocol

### Reserve before transport

1. Validate the immutable authorization snapshot in Core.
2. Start BEGIN IMMEDIATE.
3. Enforce total ledger capacity and unique request/idempotency keys.
4. Reject if unresolved intents from a previous process still require reconciliation.
5. Insert reserved intent and intent_reserved audit event in the same transaction.
6. Commit.
7. Only after commit may a future Core coordinator call an injected transport.

If reservation, audit insertion, or commit fails, the transport must not be called. There is no preflight-only capacity check.

### Commit result

After the response has been fully bounded and validated:
1. Start BEGIN IMMEDIATE.
2. Re-read the intent and require state reserved.
3. Require exact provider/endpoint/revision, endpoint digest, locator digest, expected artifact digest and media type match.
4. Update the intent once to completed and write artifact digest/size.
5. Append the terminal audit event in the same transaction.
6. Commit.

Transport or response failures append a terminal failure event with no artifact digest/size. Raw exceptions are converted to fixed error codes before persistence.

### Crash recovery

A reserved intent found after process restart is uncertain: the remote request may not have been sent, may be in progress, or may have completed remotely while the local process lost the response.

- Startup must enumerate unresolved intents.
- Do not automatically replay or mark them successful.
- Block new acquisition until each unresolved intent is explicitly reconciled as interrupted (or a separately verified response receipt is supplied through an owner/Core recovery path).
- Keep its idempotency key permanently consumed.
- Append the reconciliation event and update the intent atomically.
- Never infer success from elapsed time or a missing response.

This protocol assumes a single active Core process per database. If multi-process operation is later supported, add an explicit durable process lease/epoch and fencing token before allowing concurrent reservations.

## Capacity and concurrency

- Use BEGIN IMMEDIATE for capacity, idempotency and state-transition serialization.
- Bound total retained intents/events; do not silently prune security history.
- Reserve capacity for both the intent and its terminal event at reservation time, or guarantee the terminal event slot by a durable per-intent reservation counter.
- A bounded retention/archival policy requires a separate signed/exported audit checkpoint design; no automatic deletion is permitted.
- A SQLite busy/locked error fails closed before transport.

## Trust and authority

The durable store is not the trust root. It persists exact trust snapshot revisions and digests supplied by Core. Before the transport call, the coordinator must still confirm the snapshots are current and not revoked. A changed endpoint/evidence trust revision invalidates the authorization.

The store does not enroll provider origins, verify publisher keys, approve claims, authenticate an owner, or grant network capability. Existing endpoint/publisher trust snapshots remain empty. No claim is currently VERIFIED.

## Implementation sequence

1. Add migration 013 with immutable intent rows and append-only event rows/triggers.
2. Add a SQLite repository using the existing Core-owned connection and transaction conventions.
3. Add atomic reservation, commit, explicit interrupted-intent reconciliation, idempotency and capacity tests.
4. Integrate the migration in migration test fixtures and package-resource checks.
5. Verify all five GitHub Actions jobs.
6. Only later design a Core-owned acquisition coordinator that checks current trust snapshots and calls a fake-only transport after durable intent commit.

No real transport is part of this stage.


## V0.1 implementation

The first durable-store implementation is now present:
- Migration 013 creates immutable acquisition intent identity, one-way terminal state, and append-only event tables/triggers.
- `SQLiteProviderAcquisitionStore` atomically inserts the reserved intent and `intent_reserved` event under `BEGIN IMMEDIATE`.
- Reservation refuses to proceed while any unresolved reserved intent exists, enforcing the conservative single-outstanding-intent policy.
- Completion requires exact request/provider/endpoint/revision/identity/locator/request-plan binding plus expected artifact SHA-256 and media type. The accepted byte count is bounded to 5 MiB.
- Failure, cancellation and explicit interrupted reconciliation persist no artifact digest or size.
- Capacity is bounded by total retained intents; no pruning or deletion API exists.
- Tests cover atomicity, audit rollback, duplicate keys, capacity, exact receipt binding, append-only triggers and unresolved-intent reconciliation.

This implementation is still storage-only. It does not validate the trust snapshots itself, call a transport, resolve DNS, open sockets, perform TLS/HTTP, fetch source bytes, or enable any network side effect. A reserved row is not permission to perform transport; a future Core coordinator must validate current trust and owner approval separately after the durable reservation and before transport.


## Verification record

The durable store, migration fixture updates, wheel migration-count check and concurrent reservation regression test passed the final five-job GitHub Actions matrix in run `50604040019` (test, Windows-native, MSIX manifest, Windows package smoke and package wheel). Earlier CI attempts exposed outdated migration-count/gap fixtures and a SQLite trigger-order-dependent assertion; these were corrected before the passing final-head run.
