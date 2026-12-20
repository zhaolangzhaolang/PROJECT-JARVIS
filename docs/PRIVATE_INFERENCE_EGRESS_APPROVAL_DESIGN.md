# Private Inference Egress Approval — Design Gate

Status: design only. No cloud egress implementation or network transport is enabled.

## Purpose

The inference envelope now treats user input, assistant history and retrieved context as PRIVATE by default. A caller cannot relabel those inputs PUBLIC or INTERNAL to make cloud routing eligible. This is the safe default, but it also means ordinary user conversations cannot use a cloud provider under the current egress matrix.

The future solution must be an explicit, one-shot disclosure approval. It must not lower or rewrite the data classification. PRIVATE remains PRIVATE; Core may authorize one narrowly scoped transfer after the owner reviews exactly what will leave the device and where it will go.

## Non-negotiable invariants

1. Data classification is immutable and remains PRIVATE. Approval is a separate egress authorization, not a classification downgrade.
2. A model, adapter, retrieved document, skill, provider, or caller-supplied boolean/string cannot approve egress.
3. Approval must come from an authenticated owner interaction through a trusted Core approval boundary.
4. Approval is one-shot, short-lived, replay-resistant, revocable before consumption, and fail-closed.
5. No automatic provider fallback. A different provider, model, endpoint, config revision, or registry revision requires a new approval.
6. No credential read, network call, adapter invocation or payload transmission before all approval and policy checks pass.
7. Local-only data can never be sent to a cloud endpoint, even with a general private-data egress approval.
8. No prompt, response, secret, raw credential reference, or full payload is written to ordinary audit logs.

## Approval preview

Before approval, Core constructs a read-only preview from the exact immutable inference envelope and current provider metadata. It must show:
- The exact destination provider, endpoint class, model and configuration revision.
- The exact message contents and order that will be sent, including retrieved context and any system/developer content that is part of the request.
- The data classification and reason the request is PRIVATE.
- The provider's verified data handling declaration: retention, training use, processing region and any relevant subprocessors, if known and verifiable.
- The request purpose, maximum output size, deadline and whether the operation can be repeated.
- A clear statement that approval authorizes only this one request and does not authorize model-proposed tools or other actions.

If Core cannot produce a complete, accurate preview of the bytes that will be transmitted, approval is unavailable.

## Immutable approval binding

The approval record must bind at minimum:
- Approval ID, authenticated owner principal/key ID and owner-authentication revision.
- Request ID and a cryptographic digest of the canonical exact payload (message order, source labels, content, and all context actually sent).
- Data classification (must be PRIVATE) and a digest of the preview shown to the owner.
- Provider ID, model ID, endpoint identity/class, provider config revision and current ProviderRegistry revision.
- Schema ID, maximum output bytes, deadline and a single permitted invocation purpose.
- Issued-at, expires-at, one-shot state and revocation generation.

Canonicalization must be versioned and deterministic. The digest must cover every byte sent to the provider, not merely a caller's summary or an incomplete prompt representation. Any mutation invalidates the approval.

## Consumption and concurrency

- Approval starts in PENDING and is consumed at most once.
- The Core pins the provider registry snapshot while rechecking the exact provider record and egress decision.
- Immediately before dispatch, Core verifies owner principal is still active, approval is unexpired/unrevoked, all bound digests/revisions match, provider remains enabled/trusted, and the endpoint remains CLOUD.
- Approval consumption and creation of the single dispatch intent must be atomic in the durable Core store. If transaction or audit fails, no dispatch intent is produced.
- A failed or ambiguous dispatch is not automatically retried. A retry requires a new preview and approval unless a separately designed idempotency protocol proves the original request was never transmitted.
- Registry/config changes, payload changes, deadline changes, schema changes, owner revocation, or provider trust/handling declaration changes invalidate the approval.

## Audit

Append metadata-only events for preview creation, approval grant/rejection, expiry/revocation, consumption and dispatch outcome. Record stable IDs, digests, provider/model/config/registry revisions, owner key ID, timestamps and stable result codes. Never record the raw payload, prompt, model response, secret bytes, credential reference or exception text.

## Required tests before implementation

- No approval: PRIVATE-to-CLOUD denied before credential read, audit reservation for credential access, adapter call or network.
- Valid owner approval: exact bound request can create one dispatch intent.
- Reuse, replay, expiry, owner-key revocation and approval revocation are rejected.
- Any payload/message/source/order/preview digest change is rejected.
- Provider/model/endpoint/config/registry revision change is rejected.
- Schema, output limit, deadline or purpose change is rejected.
- LOCAL_ONLY remains denied even when a valid PRIVATE egress approval exists.
- Concurrent duplicate consumption produces exactly one winner.
- Audit failure or database failure leaves no consumable approval/dispatch half-state.
- Provider fallback or endpoint substitution is rejected.
- Preview content equals the exact serialized bytes that would be transmitted.

## Explicit non-goals for this stage

- No actual cloud request, SDK, HTTP client, network call, API key onboarding or OAuth.
- No provider adapter access to approval objects, owner credentials, Core stores or HMAC keys.
- No model-controlled approval or user-interface automation.
- No automatic retries/fallback, streaming, background workers or IPC.
- No claim that an approval proves a provider's privacy statements; those statements require a separate provider trust/provenance process.


## Existing owner-auth integration constraint

The repository already has Ed25519 owner challenge authentication and a short-lived Core `AuthenticatedPrincipal`. However, the current principal carries owner ID/session/timestamps only; it does not bind the authenticated key fingerprint or an owner-identity revision. The current `require_active_owner` check validates the in-memory seal, owner ID and expiry, but does not itself re-read the owner identity's current database status.

Therefore, before implementing egress approval:
- Extend the authenticated principal to bind the exact enrolled owner key fingerprint and identity revision used during challenge redemption.
- Add a Core repository check that confirms the owner identity is still active and the key/revision still matches at preview, approval and consumption.
- Revocation must invalidate already-issued principals and pending approvals immediately, not merely after the five-minute principal TTL.
- Keep the private key in the OS key vault; never expose it to the approval service, provider adapter, model or audit.
- Tests must revoke the owner after principal issuance and prove the same principal cannot approve or consume an egress authorization.
