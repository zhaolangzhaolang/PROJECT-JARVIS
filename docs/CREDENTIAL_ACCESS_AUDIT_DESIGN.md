# Credential Access Audit V0.1

## Purpose

Provide bounded, append-only, metadata-only evidence of Core credential read attempts. The ledger deliberately does not accept credential references, permit IDs, secret bytes, prompts, model output, exception text or tool proposals.

## Event fields

- monotonic in-process sequence
- request ID and provider ID
- provider configuration revision and confirmed binding revision
- fixed operation enum (`read`)
- timezone-aware event timestamp
- allowlisted stable outcome code

## Security properties

- Immutable event records and snapshots.
- Strict identifier, revision, timestamp and outcome validation.
- Hard capacity; refuse new writes rather than silently evict history.
- No persistence or Runtime integration in V0.1.
- Audit ledger capacity must be reserved before any secret read. A failure to reserve must fail closed.

## Limitations

This is an in-memory evidence ledger, not tamper-proof or durable audit. It does not establish that a provider used a credential, and it must never be treated as authorization itself.
