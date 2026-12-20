# Private Inference Egress Preview — Core Contract

Status: design contract only. No egress preview, approval record, dispatch intent, credential read or network transport is enabled.

## Goal

Create a byte-accurate, immutable preview for one PRIVATE inference payload and one exact CLOUD destination. The preview is a disclosure artifact for an authenticated owner; it is not itself permission to transmit. PRIVATE remains PRIVATE. LOCAL_ONLY is categorically ineligible.

## Current implementation facts and gaps

- `CoreInferenceEnvelope` is HMAC-authenticated by `InferenceEnvelopeAuthority`. Its canonical form includes request ID, provider/model route, config revision, schema, classification, ordered source/content messages, input byte count and registry revision.
- The ordinary router correctly excludes CLOUD for PRIVATE. It therefore cannot be reused as a hidden cloud-routing bypass.
- `ModelProvider` currently exposes provider ID, endpoint class, model IDs, capabilities, enabled state, priority and config revision. It does not define a Core-owned concrete endpoint identity, transport binding, or verified data-handling declaration.
- Persisted provider configuration deliberately excludes credential references. No real provider transport is available or permitted at this stage.
- Owner authentication now binds the principal to the enrolled key fingerprint and the existing privileged owner-review write validates live owner state inside `BEGIN IMMEDIATE`. GitHub Actions #1238 passed all five jobs. New egress mutations must repeat this transaction-scoped check.

These gaps mean a useful preview cannot yet claim an exact network destination or verified provider privacy handling. Do not fabricate an endpoint URL, retention policy, processing region, or training-use statement.

## Preview data model

The future immutable preview record should contain only bounded, canonical data:

- `preview_id`: Core-generated random identifier.
- `canonicalization_version`: fixed integer, initially 1.
- `request_id`, `purpose`, `schema_id`, `deadline`, `max_output_bytes`.
- `payload_digest`: SHA-256 over the exact canonical serialized request body that a future Core transport will send. The body includes all messages in order, each source label and exact UTF-8 content, plus any transport-level fields actually transmitted.
- `payload_bytes`: exact byte length of that canonical body.
- `classification`: must equal PRIVATE. LOCAL_ONLY is rejected before preview creation.
- `provider_id`, `model_id`, `endpoint_id`, `endpoint_revision`, `provider_config_revision`, `registry_revision`.
- `provider_handling_evidence_digest` and evidence revision, but only after a separate trusted provenance verifier has validated the declaration. Unknown fields remain explicitly UNKNOWN; approval cannot turn unknown into verified.
- `owner_id`, `owner_key_fingerprint`, `owner_identity_revision`.
- `preview_digest`: SHA-256 over the canonical preview fields excluding this digest and mutable lifecycle state.
- `created_at`, `expires_at`, initial state PENDING.

The preview must not contain secret bytes, credential references, private key material, model responses, or caller-controlled approval flags.

## Canonical payload contract

1. Canonicalization is versioned and deterministic UTF-8 JSON with sorted object keys, fixed separators, no NaN/Infinity and no duplicate keys.
2. Message array order is preserved. Each message includes the exact source label and exact content string.
3. The canonical payload is the only payload representation a future transport may send. It must not independently rebuild or normalize messages after approval.
4. The digest covers every transmitted byte, including provider-specific request metadata if it is transmitted. If the provider protocol requires a non-deterministic or secret-bearing transport body that cannot be previewed, this approval design is not sufficient and transmission remains disabled.
5. Any difference in payload bytes, endpoint, provider/model, provider config revision, registry revision, schema, output bound, deadline or purpose invalidates the preview and requires a new preview.

## Preview creation transaction

Core must:
1. Verify the envelope HMAC with the same process authority that built it.
2. Require classification PRIVATE; reject LOCAL_ONLY with a stable denial code.
3. Pin a registry snapshot under `ProviderRegistry.guard()` and resolve one explicitly selected CLOUD provider/model. This is a separate egress-intent resolution, not a modification of normal routing or an automatic fallback.
4. Require a Core-owned, immutable endpoint identity and revision. Adapter-supplied endpoint strings are never authoritative.
5. Require independently verified provider-handling evidence or visibly mark each unavailable field UNKNOWN and apply a policy that can deny preview when required evidence is missing.
6. Construct the canonical payload bytes once; derive payload and preview digests from those exact bytes.
7. Acquire the SQLite write transaction, revalidate the authenticated owner against the live owner identity, persist the immutable preview and metadata-only audit atomically.
8. Release the registry guard only after the preview has captured the exact provider/config/registry snapshot.

No credential lookup, credential permit consumption, adapter call, HTTP request or network connection occurs during preview creation.

## Approval and consumption requirements

- Approval is a distinct owner-authenticated operation. The trusted local approval surface must display the complete exact payload and destination evidence represented by the preview digest. If the full payload cannot be displayed, approval is denied.
- Approval transaction revalidates owner status/fingerprint after `BEGIN IMMEDIATE`, verifies preview digest/state/expiry, and appends the approval audit atomically.
- Consumption transaction again revalidates the owner, verifies the exact preview and approval bindings, checks revocation/expiry and current provider/config/registry/endpoint/evidence revisions, and atomically transitions PENDING approval to CONSUMED while creating exactly one fake-only dispatch intent and audit.
- Duplicate concurrent consumption has one winner. Any failure rolls back both consumption and dispatch intent.
- A failed or ambiguous dispatch is terminal for that approval. No automatic retry or fallback.
- Credential access, adapter invocation and network remain disabled until a separate review and explicit authorization after this entire fake-only lifecycle passes CI and threat review.

## Required tests

- Exact canonical payload digest and byte count, including Unicode, whitespace, message order and source labels.
- Tampered envelope rejected before preview persistence.
- LOCAL_ONLY cannot create preview, regardless of owner identity or provider.
- PRIVATE stays PRIVATE; ordinary router still cannot select CLOUD.
- Unknown/unverified endpoint or provider-handling evidence cannot be represented as verified.
- Owner revoked before preview, approval, or consumption is rejected.
- Owner revocation and protected state mutation are serialized by the same SQLite write transaction.
- Payload, preview, provider, model, endpoint, endpoint revision, config revision, registry revision, schema, deadline, output limit or purpose mutation is rejected.
- Expired, revoked, consumed, replayed and foreign-owner records are rejected.
- Concurrent approval/consumption produces exactly one terminal winner.
- Audit or storage failure leaves no partial preview, approval or dispatch intent.
- No credential access, adapter call, SDK or network call occurs in any preview/approval/consume test.

## Explicit stop conditions

Do not implement a real provider endpoint or real egress while the Core-owned endpoint identity/revision model, provider-handling provenance verifier, and trusted complete-payload approval UI are absent. Do not add HTTP, SDKs, API keys, OAuth, model calls, retries, fallback, workers or IPC in this stage.
