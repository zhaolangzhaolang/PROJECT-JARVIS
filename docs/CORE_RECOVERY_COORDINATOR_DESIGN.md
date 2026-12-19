# Core Recovery Coordinator V0.1

`CoreRecoveryCoordinator` is an explicit, bounded Core-owned entry point for
resuming durable receipt verification. It scans one digest-checked
`list_execution_reconciliation` snapshot and considers only complete ACK +
Result pairs whose two statuses are both `received`. Those pairs are passed to
`CoreReceiptVerificationBridge.resume_verification`, which reloads the
individual invocation before verifying and atomically committing both statuses.

Pairs already marked `verified` are reported without writes. Missing receipts,
partial pairs, mismatched statuses, `rejected`, and `unknown` evidence are
reported as quarantined and left unchanged. An individual bridge failure is
reported as deferred so independent later invocations can still be processed.
A failure of the repository scan itself aborts the batch before any bridge call.

The batch limit is strictly bounded to 1..1024. The coordinator creates no
threads and does not run as a background service. This V0.1 primitive is not
automatically wired into runtime startup; startup-gate integration must be a
separate lifecycle change.

## Explicit non-goals and safety properties

- No Worker launch, redispatch, retry, replay, or new Outbox/Invocation.
- No Task, Step, Invocation, or Outbox state transition and no resource release.
- No conversion of a verified dry-run receipt into task success.
- No exactly-once guarantee. A missing result or `unknown` outcome cannot prove
  that a side effect did not occur; such evidence remains quarantined for an
  explicit, separately audited decision.
- A deferred verification is not proof that the Worker failed; it means Core
  could not complete the receipt verification operation in this pass.
