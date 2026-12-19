# Durable Execution Receipt Ledger V0.1

Migration 011 adds `execution_receipts`, keyed uniquely by invocation and receipt
kind (`ack` or `result`). Each record stores canonical JSON, SHA-256 payload
digest, request digest, receive time and a verification state.

`SQLiteTaskRepository.persist_worker_receipt` accepts only a receipt bound to an
existing dispatch claim token and the exact persisted invocation request digest.
It inserts the receipt and mandatory audit event in one `BEGIN IMMEDIATE`
transaction. Duplicate receipt kinds, stale claims, mismatched request digests,
and mismatched invocation IDs fail closed.

New records are always `received`, never implicitly `verified`. This API does
not mark a task or step successful, does not change Invocation/Outbox state,
does not release resources, and does not authorize another dispatch. The Core
ResultVerifier remains responsible for semantic verification; a later explicit
Core-owned transition must record verified/rejected status.

The ledger is durable across restart and uniquely constrains one ACK and one
result per invocation. It does not authenticate a remote transport by itself:
claim-token binding is an internal Core correlation check, not cryptographic
worker identity. Unknown outcomes remain unknown and are never automatically
retried.


## Receipt Verification Persistence V0.1

The repository now exposes a read path that parses the stored JSON and recomputes its canonical SHA-256 digest before returning a receipt. A mismatch fails closed. A separate Core-only status API permits exactly one transition from `received` to `verified`, `rejected`, or `unknown`; repeat decisions and state regression are rejected. The transition and mandatory audit event share one SQLite transaction. This records a verifier decision only: it does not advance task, step, invocation or outbox state and does not release resources. The caller must be trusted Core code; this persistence API does not itself perform semantic verification.


A result receipt is accepted only after a durable ACK receipt exists for the same invocation and request digest, and that ACK explicitly records `accepted: true`. This enforces protocol ordering without treating transport acceptance as semantic result verification.


## Digest encoding alignment

The worker protocol uses the Core canonical digest form with the sha256: prefix,
while the ledger schema stores exactly 64 lowercase hexadecimal characters.
Receipt persistence now verifies either canonical protocol form against the
persisted request and stores only the normalized hexadecimal portion. When a
typed receipt includes its request_digest field, that field is checked against
the same canonical request digest before insertion. ACK and Result rows therefore
compare consistently without changing the existing migration checksum.
