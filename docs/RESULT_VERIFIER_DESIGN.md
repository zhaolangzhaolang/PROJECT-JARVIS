# Fake Worker Result Verifier V0.1

The Core-side `FakeWorkerResultVerifier` validates the dry-run protocol records
against the exact immutable `DispatchEnvelope`.

Checks include invocation binding, request and input digests, Skill ID/version,
ACK acceptance, timestamp ordering, deadline, exact dry-run status/output, and
duplicate result submission within the verifier instance.

A successful verification returns `dry_run_verified_not_executed`. It is not a
task success, step success, execution completion, or permission to release a
real worker lease. This verifier is intentionally stateless with respect to
SQLite and has no method to mutate durable task state.

The duplicate guard is in-memory and does not survive restart. Durable ACK/result
persistence, authenticated transport identity, timeout supervision, and
unknown-outcome reconciliation are future Core-owned work. No automatic retry
or real Worker activation is enabled.


## Durable Core Receipt Bridge V0.1

`CoreReceiptVerificationBridge` accepts the exact Core-issued `DispatchEnvelope`
and typed Fake Worker ACK/result records. It persists both through the repository,
reloads them from SQLite, validates exact field sets and record kinds, restores
strict dataclasses, and invokes `FakeWorkerResultVerifier` on the reloaded
records. Successful receipts receive audited `verified` statuses; semantic
verification failures are marked `rejected` when the mandatory audit can be
committed. Persistence failures remain unresolved rather than being represented
as successful verification.

The returned status remains `dry_run_verified_not_executed`. This bridge does
not update task/step/invocation/outbox state, release resources, authorize real
execution, or authenticate a remote transport. It is an in-process prototype
boundary; production transport authentication and crash reconciliation remain
future work.


## Atomic receipt-pair status transition

The bridge now submits ACK and Result status decisions as one receipt set. The
repository checks that every receipt is still in received state, updates the
whole set, and writes one mandatory audit record per receipt inside one
BEGIN IMMEDIATE transaction. If any status update or audit insert fails, the
entire set rolls back; the bridge cannot leave ACK verified while Result remains
received. The older single-receipt API remains available for explicit one-record
decisions such as a non-accepted ACK.
