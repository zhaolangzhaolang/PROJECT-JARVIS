# Inference Envelope Provenance and Classification Integrity

Status: design gate; not yet implemented.

## Problem

A frozen `CoreInferenceEnvelope` prevents ordinary mutation but is not an authenticity boundary. A caller can construct the dataclass directly or use `dataclasses.replace` to change `data_classification`, messages, route metadata, limits, or registry revision. The current builder also accepts `ModelRouteRequest.data_classification` from its caller. Registry snapshot pinning prevents concurrent registry drift, but it does not authenticate the envelope or the classification decision.

The credentialed fake bridge must remain test-only until this design is implemented and verified.

## Security goals

1. Any change to a security-relevant envelope field after issuance is rejected before credential audit reservation, permit consumption, or native secret access.
2. Classification is derived from Core-trusted input provenance, never from model output or a caller-selected enum/string.
3. Untrusted user text, assistant history, and retrieved context default to at least PRIVATE. A caller cannot relabel these inputs PUBLIC to permit cloud egress.
4. Route selection and egress checks use the same authenticated classification decision.
5. The provider registry revision and exact route are bound to the envelope.
6. The mechanism is process-local and fail-closed. It is not represented as protection against arbitrary malicious code already executing inside the Python Core process.

## Trusted classification model

Introduce an immutable Core-issued classified-input record. Its provenance must be assigned at the trusted Core intake/retrieval boundary, not supplied by the model or by a free-form request field.

Initial conservative policy:
- `user`, `assistant_history`, and `retrieved_context` are PRIVATE by default.
- No current public-source provenance is accepted. Therefore no current caller can mark arbitrary prompt/context content PUBLIC.
- LOCAL_ONLY may only be issued by an explicit Core policy decision for a source/flow that requires local processing; it cannot be requested by a model proposal.
- A future PUBLIC classification requires a separately specified, authenticated provenance kind and allowlisted source registry. Absence or uncertainty resolves to PRIVATE, never PUBLIC.

The builder must ignore or remove the caller-controlled `ModelRouteRequest.data_classification` as an authority. Routing must be constructed from the Core-issued classified-input record.

## Envelope authenticity

Add a process-local `InferenceEnvelopeAuthority` owned by Core composition:
- Generate a random HMAC-SHA-256 key at authority construction; never persist, log, serialize, or expose it.
- Builder issuance and bridge verification use the same authority instance.
- Canonical serialization uses a fixed schema/version, UTF-8 JSON, sorted keys, compact separators, explicit enum values, and strict primitive types. Reject duplicate/unknown fields and non-finite numbers.
- Authenticate every security-relevant field: request ID/provider/model/deadline/output limit; route provider/model/reason/config revision; schema ID; derived classification and provenance identifier; each message source and exact content; input byte count; registry revision; envelope format version.
- Store only the immutable authentication tag with the envelope. Use constant-time comparison.
- Direct construction or `dataclasses.replace` without a valid tag must fail verification.
- The authority must not offer a public arbitrary-sign operation. Only the Core builder's issuance path may mint an envelope. Python module privacy is an API discipline, not an in-process sandbox.

No credential access is allowed before authenticity verification. Verification must happen while the same registry snapshot is pinned and before invoking `CoreCredentialInvoker`.

## Locking and ordering

The bridge order is:
1. Pin current ProviderRegistry snapshot.
2. Verify envelope authenticity against the Core authority.
3. Confirm envelope registry revision and exact current provider/config record.
4. Recompute and enforce egress from authenticated classification.
5. Confirm exact built-in fake adapter type.
6. Invoke the mandatory-audit credential seam.
7. Validate the fake response in Core.
8. Release the registry guard.

No permit is consumed and no native secret read occurs for failed envelope authenticity, stale registry, route mismatch, or egress denial.

## Required tests

- Valid builder-issued envelope verifies.
- Directly constructed envelope and missing/altered authentication tag reject.
- `dataclasses.replace` tampering rejects for classification, message source/content, request ID, deadline, output limit, schema, route provider/model/config revision, and registry revision.
- A user/history/retrieved message cannot be downgraded to PUBLIC by changing a request enum or envelope field.
- Tampered/stale/egress-denied envelopes fail before audit reservation, permit consumption, native read, or adapter invocation.
- Registry update remains blocked for the entire guarded invocation.
- Canonical encoding is deterministic and rejects unsupported values.
- Authority restart invalidates prior process-local envelopes; this is acceptable because envelopes are ephemeral and must not be persisted.

## Explicit non-goals

- This is not a sandbox against arbitrary code execution inside the Core process.
- No real provider SDK, HTTP, network, API key onboarding, Runtime activation, automatic fallback, Worker, process, or IPC integration.
- No model-proposed tool execution or model-controlled authorization.
- No claim that HMAC alone makes caller-supplied classification trustworthy; classification provenance must be independently Core-owned.
