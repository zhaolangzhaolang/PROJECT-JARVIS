# Core Credential Resolver V0.1

## Scope

This is a Core-only bridge between the one-shot credential permit, the process-local confirmed binding registry, and the Windows Credential Manager adapter. It is not a provider adapter and does not make network requests.

## Required checks

- The provider must be a valid Core-owned provider record.
- A current confirmed binding must exist for the exact provider ID.
- Provider credential reference, permit reference, binding reference and binding revision must match.
- Provider configuration revision and request ID must match the permit.
- The one-shot permit is consumed before native secret retrieval. A native read failure therefore requires a fresh permit.
- Native store errors are converted to stable, non-secret resolver errors.
- Binding state is checked again after the native read. If it changed during retrieval, the returned mutable buffer is wiped and resolution fails.

## Secret lifetime

The resolver returns a short-lived `CredentialLease` containing a mutable bytearray. Core code must use it in a context manager and close it immediately after the narrowly scoped operation. `core_bytes()` exposes a read-only memoryview, not a mutable buffer. The lease must never be passed to model/provider adapters, prompts, logs, audit, SQLite or tool proposals.

Python cannot guarantee erasure of all copies or prevent a caller from retaining a memoryview. This is best-effort lifetime reduction, not memory isolation. No real provider transport is integrated.

## Explicit non-goals

No onboarding UI, persistent binding registry, rotation workflow, API SDK, HTTP, network, Runtime activation or real model request. The adapter is still separately platform-guarded and uses session-persistent Windows Credential Manager entries.
