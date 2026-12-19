# Execution Outcome Reconciliation V0.1

ExecutionOutcomeReconciler produces a read-only snapshot by joining each
Invocation, Outbox row, and its optional durable ACK/result receipts. The SQLite
query verifies each stored receipt payload against its canonical SHA-256 digest
before exposing it.

The classifier distinguishes:

- not_dispatched: only a prepared invocation with a pending outbox and no receipts.
- dispatch_outcome_unknown: a claimed/delivered/unknown outbox or an invocation
  that crossed the dispatch boundary without durable receipt evidence.
- ack_received_result_missing: an ACK exists but no result exists. This is
  unresolved; an ACK is not proof of task completion and does not authorize replay.
- result_pending_verification: a durable result is available for Core verification.
- verified_dry_run_not_executed: both ACK and result are verified; this is
  explicitly not execution or task success.
- rejected, unknown, or manual_review_required for terminal or inconsistent evidence.

Every snapshot includes automatic_retry_allowed=false and state_mutated=false.
The reconciler performs no writes, state transitions, resource release, or retry.
In particular, a missing result after dispatch cannot prove that a worker did not
perform an action. Unknown outcomes remain quarantined pending an explicit,
separately audited operator/Core decision.

Receipt-pair verification is atomic: ACK and result receive their status changes
and mandatory audit records in one SQLite transaction. A failure cannot leave
one receipt verified while the other remains received.

This version is a conservative evidence classifier, not a recovery executor.
It does not authenticate remote worker identity or prove exactly-once execution.


## Crash Recovery Verification V0.1

CoreReceiptVerificationBridge.resume_verification(invocation_id) reloads the
canonical persisted request plus the ACK and Result receipts from the
digest-checked SQLite snapshot. A complete pair with both statuses received is
re-verified and atomically marked verified with mandatory audits. A complete
pair already marked verified can be reconstructed idempotently without writes.

The operation never contacts or restarts a Worker, never creates a new Outbox
entry, and never replays the requested action. Missing Result, mismatched pair
statuses, rejected receipts, and unknown receipts are left untouched. Historic
recovery checks that the worker's ACK/result timestamps were before the original
deadline, so a Core restart after that deadline does not invalidate a previously
completed and persisted response. This is verification recovery, not execution
recovery or an exactly-once guarantee.

Recovery additionally checks both durable receipt received_at timestamps. The
worker's ACK/result timestamps and Core's persisted receipt-arrival timestamps
must all precede the original deadline. A delayed receipt first persisted after
the deadline is rejected, even if its worker-reported completion time is earlier.
