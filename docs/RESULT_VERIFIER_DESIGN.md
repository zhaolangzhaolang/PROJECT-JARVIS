# Fake Worker Result Verifier V0.1

The Core-side `FakeWorkerResultVerifier` validates the dry-run protocol records
against the exact immutable `DispatchEnvelope`.

Checks include invocation binding, request and input digests, Skill ID/version,
ACK acceptance, timestamp ordering, deadline, exact dry-run status/output, and
conflicting duplicate receipt pairs within the verifier instance.

A successful verification returns `dry_run_verified_not_executed`. It is not a
task success, step success, execution completion, or permission to release a
real worker lease. This verifier is intentionally stateless with respect to
SQLite and has no method to mutate durable task state.

The verifier's identical-pair idempotency cache is in-memory and does not survive
restart; the durable SQLite receipt ledger is authoritative across restarts.
Authenticated transport identity and timeout supervision remain future Core-owned
work. No automatic retry or real Worker activation is enabled.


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


## Crash Recovery Verification V0.1

The bridge exposes `resume_verification(invocation_id=...)`. It reloads the
persisted invocation request and both digest-checked receipt payloads from the
SQLite reconciliation snapshot, restores the strict ACK/Result dataclasses, and
runs the same Core verifier. If both records are still `received`, their status
changes to `verified` in one audited SQLite transaction. If both are already
`verified`, the operation is read-only and idempotently reconstructs the
verification result.

Recovery never calls the Worker and never creates a new Invocation or Outbox
entry. A missing Result, partial receipt pair, rejected/unknown state, or
inconsistent status is not repaired or retried. Such evidence remains unresolved
for explicit review. Historic recovery validates that ACK and Result timestamps
were before the original deadline; it does not reject a valid persisted result
merely because Core restarted after that deadline.

The verifier's in-process duplicate guard now accepts an identical receipt pair
idempotently and still rejects a conflicting pair for the same invocation.
SQLite remains the durable authority across process restarts.

Recovery deadline validation also checks the durable ACK and Result received_at
timestamps. Historic recovery is permitted only when both the worker-reported
completion timestamps and Core's persisted receipt-arrival timestamps precede
the original deadline. A result that first reached durable storage after the
deadline is rejected even if its worker-reported timestamp is earlier.
