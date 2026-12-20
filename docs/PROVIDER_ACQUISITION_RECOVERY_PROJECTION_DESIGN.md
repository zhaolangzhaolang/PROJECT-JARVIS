# Provider Acquisition Recovery Projection Design V0.1

## Status

The fake-only acquisition bridge passed the final five-job GitHub Actions matrix in run `50604283427`. This next stage adds a read-only projection for reserved acquisition intents; it does not integrate with Runtime startup.

## Objective

Expose a bounded, immutable Core diagnostic view of acquisitions left in `reserved` state. A reserved intent is uncertain after process restart: the remote request may not have been sent, may have been in progress, or may have completed remotely while the local process lost the response.

## Projection contract

- Read only the durable SQLite acquisition store.
- Include only request ID, provider ID, endpoint ID/revision, evidence revision, method, creation time and fixed `reserved` state.
- Never include URL, source bytes, response body, credentials, idempotency key, prompt, exception text or transport metadata.
- Enforce a caller-bounded maximum result count and explicitly report truncation.
- Return frozen DTOs and tuples.
- No database writes, state transitions, automatic retries, replay, cancellation or reconciliation.

## Recovery policy

- Any unresolved item remains unresolved until a separate explicit Core recovery action reconciles it.
- The projection is diagnostic only; it does not authenticate an owner, establish source trust, or authorize transport.
- The durable store continues to block new reservations while any unresolved intent exists.
- No Runtime readiness gate is added in this stage because source acquisition is not integrated into Runtime.

## Hard boundary

No DNS, sockets, TLS, HTTP, provider SDK, credentials, model calls, owner approval UI or network access. This is not a production acquisition path.


## Verification record

The read-only recovery projection, its tests and the updated project documentation passed all five GitHub Actions jobs in run `50604422162`.


## CLI integration boundary

A separate `jarvis-core acquisition-recovery --database PATH [--limit N]` command exposes this projection without changing Runtime startup or the existing `diagnose` report schema. It validates the existing database migration history, opens SQLite in read-only/query-only mode, emits only the projection allowlist, and starts no services. Exit code 0 means no unresolved intents; exit code 4 means unresolved intents require operator attention; exit code 3 means diagnostics could not be completed. It never reconciles, retries or authorizes transport.


## Verification record — CLI integration

The separate read-only CLI command and its tests passed all five GitHub Actions jobs in run `50604817983`. Tests cover empty and unresolved ledgers, exit codes, sensitive-field omission, explicit path/limit validation, and unchanged database bytes/mtime.
