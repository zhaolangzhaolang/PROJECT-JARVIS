# Credential Access Audit V0.2 — Atomic Reservation

## Goal

Reserve an audit slot atomically before any native credential read. A capacity
check followed later by append is not sufficient because concurrent readers can
consume the last slot between those operations.

## Reservation contract

- `reserve()` acquires the ledger lock and checks
  `committed_events + outstanding_reservations < capacity`.
- The reservation is opaque, process-local, ledger-scoped and single-use.
- A reservation counts against capacity immediately. Concurrent callers cannot
  overbook the ledger.
- `commit(reservation, metadata...)` consumes the reservation and appends one
  validated immutable event under the same lock. Sequence allocation and append
  are serialized.
- An invalid commit consumes the reservation and writes no event. The caller
  must not reuse it.
- `release(reservation)` returns an unused slot. It is single-use.
- Reservations have no wall-clock TTL. They are held only by synchronous Core
  code and must be released in a `finally` path when no event is committed.
  Process termination discards the entire in-memory ledger and all reservations.
- Capacity exhaustion fails before Credential Manager access.

## Threat and concurrency boundaries

- This protects against concurrent overbooking within one Python process only.
  It is not durable, cross-process or tamper-proof audit.
- The reservation object contains no credential reference, permit, secret or
  request payload. The ledger accepts only fixed metadata fields and outcomes.
- The ledger lock is never held while calling Credential Manager or the binding
  registry. Native I/O must not occur inside a ledger critical section.
- A successful reservation is not authorization. The resolver must still
  validate provider/config/binding/request scope and consume the one-shot permit.
- Revocation cannot currently be claimed atomic with a returned lease. Resolver
  integration must define lock ordering and constrain lease use to a Core-owned
  invocation scope. Do not expose secret bytes to provider/model adapters.

## Not included

No SQLite persistence, Runtime activation, onboarding UI, provider SDK/HTTP,
network request, real model invocation, automatic fallback or Worker/IPC.


## Resolver integration — verified on Actions run #1148

The resolver can be constructed with a ledger. When supplied, it reserves a slot
before binding/permit/native-store operations, commits a fixed outcome for
binding/permit/store failures, rechecks binding after native read, and commits
`AUTHORIZED_READ` before returning a lease. If the audit capacity is exhausted,
native read does not occur. If success audit commit fails, the secret buffer is
wiped and no lease is returned.

The audit dependency is currently optional for compatibility with existing
callers. This is not acceptable as a production Core entry point: the future
Core-owned invocation facade must inject the ledger unconditionally and must
not expose an unaudited resolver constructor path.

The resolver still returns a `CredentialLease`. This is an intermediate seam,
not a final transport boundary. A future Core-owned synchronous invocation API
must keep the lease inside the Core, never pass it to a model/provider adapter,
and define revoke-versus-use linearization. A post-read binding recheck alone
does not make revocation atomic with lease use.
