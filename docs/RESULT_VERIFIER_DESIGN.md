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
