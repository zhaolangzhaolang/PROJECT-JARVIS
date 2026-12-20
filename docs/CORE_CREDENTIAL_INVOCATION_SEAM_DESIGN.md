# Core-Owned Credential Invocation Seam V0.1 — Design Gate

## Problem

The current `CoreCredentialResolver.resolve()` returns a `CredentialLease`.
Although the lease is mutable, context-managed and best-effort wiped, a caller can
retain it or use it after a binding is revoked. The post-native-read binding
recheck detects changes during the read, but cannot make revocation atomic with
subsequent lease use.

This design defines the next boundary. It is not yet implemented and does not
authorize real provider transport.

## Required API shape

A future Core-owned facade exposes a synchronous operation similar to:

```python
result = credential_invoker.invoke(
    provider=provider,
    permit=permit,
    request_id=request_id,
    now=now,
    operation=trusted_core_transport_operation,
)
```

The caller supplies only a trusted Core-owned callable. The facade itself:
1. reserves an audit slot before any secret-store access;
2. acquires the binding registry's per-process synchronization boundary;
3. reads and pins the exact current binding/revision;
4. validates provider/reference/config/request/purpose and consumes the one-shot
   permit;
5. reads the native credential;
6. revalidates native-store identity and binding while still holding the
   binding synchronization boundary;
7. invokes the trusted Core transport operation synchronously with a
   read-only borrowed view;
8. closes and best-effort wipes the lease in `finally` before releasing the
   binding synchronization boundary.

The lease and borrowed view never become return values. The facade returns only
the operation's non-secret result. The callable must be an internal Core
component, not a provider adapter, model, plugin, skill or user-supplied
callback. It must not retain/copy the view or schedule asynchronous work.

## Revocation linearization

The binding registry lock is held from the final current-binding check until
the credential-consuming operation completes and the lease is closed.

- If revoke/rebind acquires the lock first, invocation observes the missing or
  changed binding and does not read the secret.
- If invocation acquires the lock first, revoke/rebind waits until the in-flight
  synchronous operation has completed and the lease has been closed.
- Thus revoke is linearized before or after one bounded in-flight operation;
  it cannot invalidate a credential halfway through that protected operation.

This does not stop a remote provider from continuing work after the local call
returns, nor does it provide remote credential revocation. It only defines the
local Core boundary.

## Lock ordering

- Acquire audit reservation first; its internal lock is released immediately.
- Then acquire the binding registry lock.
- While holding the binding lock, consume the one-shot broker permit, perform
  native read, revalidate binding, commit audit, run the trusted synchronous
  Core operation, and close the lease.
- Never acquire the binding lock while holding the broker or audit lock.
- No resolver-wide lock is permitted if it creates an inverse order against the
  binding registry lock.
- Revoke/rebind acquires only the binding registry lock.
- Native I/O and the trusted operation never run while holding the audit
  ledger's internal lock.

The implementation must include deterministic concurrency tests for both
race orderings and must prove that no lock inversion deadlocks.

## Failure behavior

- Audit reservation failure: stop before native read.
- Binding/permit/native read failure: commit a stable allowlisted outcome; do
  not expose raw exceptions.
- Binding changed before native read: do not read.
- Native read or post-read validation failure: wipe any returned buffer.
- Audit commit failure after native read: wipe and fail closed; do not call the
  transport operation.
- Trusted operation failure: close/wipe the lease in `finally`; return a
  stable Core error without exception text or secret data.
- A permit is consumed before native read. Any failure after consumption
  requires a fresh permit/approval.

## Constraints and exclusions

- No asynchronous callback, background task, streaming generator or lease
  return.
- No model/provider adapter receives credential bytes, a lease, a borrowed
  memoryview, permit, binding registry, audit ledger or store handle.
- No real provider SDK/HTTP, external network, real model request, API
  onboarding UI, Runtime activation, Worker/IPC or automatic fallback.
- Python bytearray overwrite is best-effort cleanup, not guaranteed memory
  erasure; copies created by native APIs, Python internals or a trusted
  operation cannot be ruled out.
- The existing `resolve()` method remains an intermediate compatibility API;
  production use must be routed through the future mandatory-audit facade and
  must not expose the lease beyond the Core call frame.

## Acceptance tests

- Revocation wins before invocation: no native read and no operation callback.
- Invocation wins first: revoke blocks until callback completes and lease closes.
- Rebind during blocked native read is serialized and cannot create a stale
  returned lease.
- Callback exception still closes/wipes the lease and releases locks.
- Audit reservation exhaustion blocks native read.
- Audit commit failure after native read wipes the secret and blocks callback.
- Permit replay/expiry/scope mismatch blocks native read.
- No deadlock under repeated concurrent invoke/revoke/rebind attempts.


## Implementation status — V0.1 verified

The design above has been implemented and verified on the repository head.

- `CoreCredentialInvoker` requires concrete Core-owned broker, binding registry, credential-store adapter and audit-ledger dependencies. Audit reservation is mandatory and happens before native secret-store access.
- The binding registry guard spans permit consumption, native read, binding revalidation, audit commit, the trusted synchronous callback and lease cleanup. The registry rejects same-thread reentrant bind/revoke while guarded.
- The facade returns only a constrained non-secret result; it does not return the lease or borrowed view. Awaitable/generator results and mutable/custom result objects are rejected.
- Tests cover both revoke/invoke orderings, rebind during native read, callback exception cleanup, audit capacity and commit failure, permit scope, view cleanup and repeated concurrent invoke/revoke attempts.
- Final head `da6c89c74738d144e03f38c4f07b05f45058f907` passed all five Actions jobs in run #1163 (`50597943485`).

### V0.1 implementation limitations

- The binding registry uses one process-local registry-wide lock; this serializes credential invocations across providers.
- Python buffer wiping is best-effort only and is not guaranteed memory erasure. The callback is trusted Core code, not a sandbox; it must not copy or encode secret material into its result or retain the borrowed view.
- The legacy resolver `resolve()` method remains for compatibility and still returns a lease. Production invocation must use the mandatory-audit `CoreCredentialInvoker` path.
- This seam is not connected to Runtime or a real provider transport. No SDK, HTTP, external network or real model request is enabled.
