# Trusted Local Approval Center — Design V0.1

## Status

Design only. No frontend, local server, browser surface, notification service, or approval mutation endpoint is added by this document. The current read-only Approval Inbox CLI is a diagnostic surface, not an approval UI.

## Goals

- Give the owner a local, inspectable place to review pending approval tickets.
- Keep all decisions inside the existing Core owner-authenticated `decide_approval` transaction.
- Treat every string originating in a task, skill, model, provider, target, or persisted snapshot as untrusted display data.
- Keep the approval surface read-only until an independent owner-authentication and confirmation interaction is available.

## Trust boundaries

1. **Core is authoritative.** The UI receives a bounded immutable projection. It cannot create approvals, change ticket status, issue capabilities, claim Outbox entries, or dispatch work.
2. **The UI is not an authority.** A button click, browser event, JavaScript message, local HTTP request, model proposal, or caller-supplied owner ID is not proof of owner identity.
3. **Owner authentication remains Core-owned.** The existing short-lived Ed25519 challenge/principal flow is the only decision authentication path. The private key must remain outside JARVIS; the UI must never receive private-key bytes or manufacture an `AuthenticatedPrincipal`.
4. **Decision transaction remains atomic.** The Core re-reads the active owner identity and key fingerprint inside `BEGIN IMMEDIATE`, verifies the principal and exact approval/snapshot binding, and commits decision plus audit together.
5. **No remote approval.** No cloud relay, browser extension, model/tool call, remote notification action, or internet-reachable endpoint may decide an approval.

## Read-only presentation contract

- Display pending items first, then risk level and creation time using Core-provided ordering.
- Clearly distinguish persisted `status` from derived `display_state`; an expired display state does not itself mutate the ticket.
- Prominently show risk level, privacy classification, reversibility, expiry, skill identity/version, target reference, and snapshot integrity.
- Mark legacy tickets without a bound Action Snapshot as **unbound** and never present them as safely reviewable.
- Render all dynamic values as inert text. Escape markup, disable HTML/Markdown interpretation, scripts, links, auto-navigation, remote images, file previews, and active content.
- Never render raw credential material, capability tokens, prompts, raw model output, or arbitrary exception text.
- The current inbox DTO intentionally contains digests rather than raw parameters/data-scope. A digest is not a human-readable action preview. Therefore this DTO alone is insufficient for final owner approval of a consequential action.

## Required future review envelope

Before any approval UI can offer a decision control, Core must produce a separately designed, immutable review envelope that:
- is derived from the exact persisted Action Snapshot and revalidated against the pending ticket;
- presents the complete human-relevant operation, target, parameter values, data scope, privacy, risk, reversibility, and side effects without exposing secrets;
- distinguishes Core-authored policy metadata from untrusted skill/model descriptions;
- has a canonical digest bound to approval ID, snapshot ID/digest, task/step and expiry;
- fails closed when a field cannot be rendered safely or a secret cannot be reliably excluded;
- is pinned for the entire review and decision flow, with Core revalidation immediately before the decision transaction.

The design must explicitly resolve how sensitive parameter values are shown or redacted without making the owner approve an opaque action. A redacted preview cannot be described as complete.

## Independent confirmation requirement

- A future decision interaction must redeem a fresh, short-lived Core challenge through the enrolled owner authenticator.
- The confirmation must bind the exact review-envelope digest, approval ID, intended decision, and nonce; changing any field requires a new challenge.
- The private key stays with the authenticator. JARVIS receives only the signature/proof required by the existing Core authentication service.
- The UI must not be able to silently confirm by replaying a prior signature or reusing a stale principal.
- The implementation must document the authenticator's user-presence/user-verification guarantees and limitations. A same-process button click or same-origin JavaScript callback is not an independent confirmation channel.
- No Windows Hello, WebAuthn, hardware token, or OS key-store API is selected or claimed implemented by this design. That choice requires a separate platform threat-model and compatibility review.

## Local application constraints

- Prefer a native local process with an authenticated, narrowly scoped IPC contract over an unauthenticated localhost HTTP server.
- Do not add arbitrary shell execution, generic RPC, file browsing, plugin loading, or model access to the UI bridge.
- Bind the UI to a single Core-owned read-only query interface. The only future write operation may be a narrowly typed approval decision request carrying a Core-authenticated proof; it must not accept caller-supplied actor identity as authority.
- Enforce local-user/session binding, message size limits, replay protection, request correlation, timeouts, and fail-closed startup. No network listener.
- Do not start a background worker or dispatcher as a side effect of opening the approval center.

## Acceptance gates before implementation

1. Complete the immutable human-readable review-envelope design and adversarial rendering test matrix.
2. Select and threat-model the independent owner authenticator; prove challenge freshness, user presence/verification, signature binding, replay rejection, and revocation behavior.
3. Design authenticated local IPC and process lifecycle; do not expose a generic command channel.
4. Define safe UI dependency/update provenance and a minimal attack surface.
5. Implement read-only rendering first. Keep decision controls absent until all previous gates pass.
6. Add decision integration only through the existing Core-authenticated API and transaction, with concurrency, expiry, revocation, audit rollback, and stale-review tests.
7. Keep Worker, shell, network acquisition, provider SDK, and real model egress disabled.

## Current implementation boundary

- Read-only inbox projection: implemented separately in `jarvis_core/approval_inbox.py`.
- Read-only `approval-inbox` CLI: implementation added; GitHub Actions verification pending.
- Owner-authenticated approval mutation: implemented and CI-verified in the Core repository.
- Human-readable review envelope, local UI, independent authenticator integration, and authenticated UI IPC: not implemented.
