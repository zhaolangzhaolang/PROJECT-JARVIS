# Provider Credential Boundary V0.1

## Purpose
Define a Core-owned authorization gate for future provider credential resolution. This is not a vault and does not load or hold secret material.

## Implemented contract
- `CredentialAccessBroker` issues a short-lived, one-shot permit only for an enabled `ModelProvider` with an opaque credential reference.
- Permit scope binds provider ID, credential reference, provider configuration revision, request ID and the sole allowed purpose (`provider_inference`).
- Permit TTL is bounded to at most 15 minutes; request IDs and timestamps are validated.
- Consumption revalidates the exact issued permit, current provider metadata/revision, enabled state, request binding and expiry. Replay, mismatch, expiry and capacity exhaustion fail closed.
- The outstanding permit ledger is bounded. Expired permits are reclaimed when issuing new permits; consumed permits are removed immediately. No unbounded replay-history set is retained, and unknown/replayed permits fail closed.
- A successful consume returns non-secret receipt metadata only. It does not return a key, token, password, OAuth grant, network handle or provider adapter.

## Explicitly not implemented
- No OS keychain, encrypted vault, secret storage, secret retrieval, credential rotation, OAuth, environment-variable reading, network calls, SDKs or provider invocation.
- The permit is for a future trusted Core-side resolver only; it must never be passed to an untrusted model or provider adapter.
- The broker is process-local. Restart invalidates all outstanding permits. This is an authorization primitive, not cryptographic isolation from code already executing inside the Core process.
- Durable provider configuration intentionally omits credential references. A separate trusted binding/provisioning flow and threat model are required before this broker can be connected to a real secret resolver.

## Security rule
Models and adapters never receive credential references or permits. Only a separately reviewed Core-owned resolver may consume a permit in a future milestone. No real credentials are accepted by this V0.1 implementation.


## Hardening follow-up
- Removed the unbounded consumed-permit ID set. A consumed permit is no longer in the issued ledger, so replay is rejected as unknown without retaining an ever-growing history.
- New issuance reclaims expired outstanding permits before checking capacity. Expired permits therefore cannot permanently exhaust the bounded in-memory ledger.
- Regression test verifies expired permit reclamation and rejection of the expired permit.


## Provisioning gate
See `PROVIDER_CREDENTIAL_PROVISIONING_DESIGN.md` for the separate confirmation-gated opaque-handle binding layer. It is not a vault and is not yet wired into Runtime.
