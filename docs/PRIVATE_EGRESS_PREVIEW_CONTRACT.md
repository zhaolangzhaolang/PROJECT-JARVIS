# Private Egress Preview Contract V0.1

Status: design contract only. No preview API, owner approval, dispatch intent, provider SDK or network transport is enabled.

## 1. Separate local inference from a cloud egress candidate

The current Core inference builder conservatively classifies user input, assistant history and retrieved context as PRIVATE and only routes PRIVATE to LOCAL/TEST providers. Do not weaken this rule.

A private cloud preview is not a normal inference route and must not rewrite the signed `CoreInferenceEnvelope` route. The safe sequence is:

1. Build and authenticate the ordinary PRIVATE envelope using the current local route.
2. The owner explicitly chooses a cloud provider/model candidate for review.
3. Core resolves that exact candidate from the current immutable ProviderRegistry snapshot.
4. Core creates a read-only egress candidate preview that binds the existing signed envelope digest to the separate target provider metadata.
5. Only after a later owner approval may Core create a new one-shot egress authorization and a cloud-targeted dispatch intent.

The preview step does not make cloud routing eligible, does not create a capability, and does not authorize a dispatch. It must never call an adapter.

## 2. Exact payload contract

The preview must be built from the complete Core-authenticated envelope, not from a caller-supplied summary or UI text.

The payload digest must bind:
- Request ID, deadline, output bound and schema ID.
- Every message in original order, with exact source label and UTF-8 content.
- Exact message count and input byte count.
- A versioned canonical serialization format and its encoding.
- The signed envelope's data classification and registry revision.

The preview display must show the complete messages and exact content that are covered by the digest. No truncation, summarization, redaction or reordering is permitted in the approval view. If the UI cannot render the complete content, approval is unavailable. The UI may separately provide a summary, but the exact content must remain inspectable.

The payload digest is not yet the final provider HTTP body digest. A future provider-specific serializer must be a Core-owned deterministic component whose exact output bytes are shown or fully inspectable before approval. The eventual adapter must receive those exact approved bytes and must not add, remove, reorder, normalize or reconstruct message content after approval. If provider-specific serialization changes, the preview and approval must be invalidated.

## 3. Target binding

The preview must pin:
- Provider ID and exact endpoint identity.
- Endpoint class, which must be CLOUD.
- Model ID.
- Provider config revision.
- ProviderRegistry revision.
- Schema ID, request ID, deadline and output bound.
- Invocation purpose and a single-request maximum.
- Owner ID, enrolled key fingerprint and identity revision.

A stale registry, changed provider record, changed config, disabled provider, model mismatch or endpoint substitution invalidates the preview. No automatic fallback is allowed.

## 4. Provider data-handling trust gate

The current repository has provider registration and endpoint classification, but no verified provider data-handling declaration registry. Therefore a cloud candidate cannot become approval-eligible yet.

Before owner approval is offered, Core must have independently verified, versioned provider handling evidence for:
- Retention duration and deletion behavior.
- Training use and opt-out status.
- Processing region and cross-region transfers.
- Subprocessors and onward disclosure.
- Security contact and incident notification commitments.
- Evidence source, verification timestamp, expiry/review date and verifier identity.

Provider marketing claims, model output, a provider-supplied boolean, or a user-entered description are not verification evidence. Unknown fields remain UNKNOWN; unknown is not treated as safe. Until this trust gate exists, previews may be diagnostic-only and must clearly state that approval is disabled.

## 5. Owner and storage boundary

Preview creation must:
- Require a Core-sealed, unexpired owner principal.
- Re-read current owner status and key fingerprint from the trusted repository.
- Perform the check inside the same `BEGIN IMMEDIATE` transaction that writes the preview metadata and audit event.
- Bind the preview to the exact owner fingerprint/revision.
- Fail closed if the identity lookup or audit write fails.

Durable storage may contain preview ID, owner ID/key fingerprint, payload digest, preview digest, target provider/model/endpoint, config/registry revisions, schema, request bounds, timestamps and stable status codes.

Durable storage and ordinary audit must not contain raw message content, full payload bytes, prompts, model responses, secrets, credential references or exception text. The full display projection and exact payload bytes remain ephemeral in Core memory. If they are not available later, the owner must create a fresh preview; Core must not reconstruct an old approved payload from a digest.

## 6. Revocation, expiry and concurrency

- Preview expires no later than the inference deadline and has a short bounded lifetime.
- Owner revocation, provider trust evidence expiry/revocation, provider disablement, registry/config revision change, payload mutation or preview expiry invalidates it.
- Approval must bind the exact preview ID and digest and be consumed once.
- Approval and dispatch-intent creation must be atomic with audit.
- Two concurrent attempts to consume one approval produce exactly one winner.
- A failure after a possibly transmitted request is ambiguous; never automatically retry or fall back.

## 7. Required tests before preview is approval-eligible

- A normal PRIVATE envelope is signed and routed locally.
- Preview candidate pins one exact CLOUD provider/model from the current registry without changing the envelope's PRIVATE classification or local route.
- LOCAL_ONLY cannot create a cloud preview candidate.
- Envelope tampering or foreign authority is rejected before persistence/audit.
- Any message source/content/order, request bound, schema, deadline, provider, endpoint, config revision or registry revision change invalidates the digest/binding.
- Stale or disabled provider and unknown/expired trust evidence leave approval disabled.
- Owner principal issued before revocation cannot create a preview.
- Revocation racing preview persistence is serialized by the same SQLite write transaction.
- Audit/database failure leaves no preview record.
- Preview and audit storage contain no raw payload or secret.
- No credential read, adapter call, network request or dispatch intent occurs during preview.

## 8. Explicit non-goals

- No cloud provider API request, SDK, HTTP client, socket or network transport.
- No credentials are read during preview.
- No automatic fallback, retries, streaming, worker, process or IPC.
- No model, provider or skill can approve egress.
- No PRIVATE-to-PUBLIC relabeling; LOCAL_ONLY is permanently ineligible for cloud.
