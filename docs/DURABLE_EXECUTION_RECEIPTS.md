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
