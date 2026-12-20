# Provider Credential Provisioning V0.1

## Goal
Provide a narrow Core-side gate for associating a provider with an opaque credential handle only after a separate trusted confirmation authority verifies an explicit user confirmation.

## Implemented
- `CredentialBindingRegistry` accepts only a valid enabled provider, a bounded opaque handle ID and a confirmation ID.
- A trusted injected `ProvisioningConfirmationVerifier` must return exactly `True`. Exceptions and negative results fail closed. Model output and provider adapters are not trusted verifiers.
- Bindings are process-local, immutable records. Rebinding requires a fresh confirmation; revocation removes the binding and advances the registry revision.
- Capacity is bounded. Snapshot ordering is deterministic.
- Only opaque reference IDs are accepted; secret-like prefixes are rejected. No secret material is accepted by this API.

## Critical limitations
- This is not a user interface and does not itself prove a human clicked anything. Security depends on a future trusted UI/approval component implementing the verifier correctly.
- No Windows Credential Manager, DPAPI, OS keychain, encrypted vault, durable binding store, secret import, secret retrieval, rotation, OAuth, environment access, HTTP or SDK is implemented.
- Bindings are lost on process restart. Provider configuration persistence continues to omit credential references.
- The binding registry is not yet wired into Runtime or the inference orchestrator. CredentialAccessBroker remains a separate metadata-only permit gate.
- A future vault adapter must keep secret material inside a separately reviewed Core-owned boundary; never return it to model prompts, adapters, plugins, logs, or audit records.

## Next gates
1. CI across Linux/Windows/package jobs.
2. Design and review a Windows-backed secret storage implementation, including user profile scope, ACLs, DPAPI/key management, backup/restore, rotation and recovery.
3. Design a trusted confirmation UI and authority proof that cannot be fabricated by model output.
4. Only then integrate the reference registry, one-shot broker and a Core-only resolver. No real provider invocation until adapter isolation is proven.


## One-time confirmation hardening
- The verifier contract is explicitly consume_confirmation, not reusable verification. Implementations must atomically consume a confirmation ID bound to the provider and opaque reference; replay must return false.
- The current module delegates atomic one-time consumption to the trusted authority and fails closed if that authority is unavailable. The test fake rejects reused confirmation IDs.
- See WINDOWS_PROVIDER_SECRET_STORAGE_THREAT_MODEL.md for the design-only Windows storage threat model. No real secret storage is implemented.
