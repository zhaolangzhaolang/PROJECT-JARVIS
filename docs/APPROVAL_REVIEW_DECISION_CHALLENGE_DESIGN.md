# Approval Review Decision Challenge — design only

## Status

Design only. No schema migration, challenge API, signature verification path, approval decision mutation, UI, IPC or authenticator integration is added.

## 1. Existing boundaries

- `AuthenticatedPrincipal` is a short-lived Core-created owner context, currently valid for up to 300 seconds.
- The existing generic owner-auth challenge signs owner identity, challenge ID, nonce and timestamps. It proves possession of the enrolled Ed25519 key for that generic challenge; it does not bind an approval, snapshot, review digest or intended decision.
- `decide_approval` currently revalidates the live owner row inside `BEGIN IMMEDIATE`, then changes the pending approval and writes audit atomically. It does not bind a review digest or a separate transaction-specific signature.
- The Approval Review Envelope V0.1 is a transient, read-only, fixture-only projection. It is not persisted and is not an authority.

Do not overload or silently change the generic owner-auth challenge domain. Approval decisions need a separate versioned challenge contract.

## 2. Proposed challenge payload

A future canonical, bounded, strict-JSON payload should bind exactly:

- schema version, fixed audience and distinct domain (for example `JARVIS_APPROVAL_REVIEW_DECISION_V1`);
- challenge ID and 256-bit random nonce;
- owner ID and the live enrolled public-key fingerprint/revision;
- approval ID and intended decision (`approved` or `rejected`);
- snapshot ID and snapshot digest;
- review schema version and exact review digest;
- issue time and short expiry (proposed maximum 90 seconds).

No raw action parameters, preview text, secrets, credential references, capability tokens, prompts or model output belong in the challenge or audit. The review digest is a binding, not a replacement for the trusted display of the full review envelope.

## 3. Issuance contract

1. Core builds and verifies the exact review envelope from the pending approval and transient canonical input.
2. An already authenticated owner principal is required; owner ID strings are never sufficient.
3. In one `BEGIN IMMEDIATE` transaction, Core revalidates the principal against the live owner row, reloads the exact approval, requires pending/unexpired state, verifies the bound Action Snapshot, and checks approval/snapshot IDs and digests against the envelope.
4. Core creates a cryptographically random one-time challenge, stores only the canonical challenge payload plus a nonce hash and allowlisted metadata, and writes a metadata-only audit in the same transaction.
5. The challenge is scoped to one owner, one approval, one snapshot, one review digest and one intended decision. Any changed field requires a new envelope and challenge.

Challenge issuance must not change approval state, create capability/outbox records, dispatch work or grant execution rights.

## 4. Redemption and decision contract

A future single Core repository operation should perform all steps inside one `BEGIN IMMEDIATE` transaction:

1. Load the challenge and require it exists, is unconsumed, canonical, within its validity window and has the exact fixed audience/domain/schema.
2. Re-read the live owner row; require active status and exact public-key fingerprint/revision equality with both challenge and authenticated principal.
3. Verify the Ed25519 signature over the exact canonical challenge bytes. Invalid signatures consume the challenge with a terminal denied outcome and audit; transaction/audit failure rolls back all changes.
4. Require the caller's immutable review envelope to verify again and match the challenge's approval ID, snapshot ID/digest, review digest and intended decision. Do not accept a caller-supplied digest without the full Core envelope verification.
5. Reload the approval and snapshot, require pending/unexpired state and exact binding equality; recheck owner identity again in the same transaction before mutation.
6. Atomically consume the challenge, change approval to exactly the signed intended decision, and write the audit record. A concurrent second redemption has no winner.
7. Return only a safe outcome. Do not issue a capability or prepare an invocation in this operation.

If the challenge is stale, replayed, revoked, bound to a changed snapshot/review/decision, or audit cannot be committed, fail closed. A fresh review and challenge are required.

## 5. Important distinction: key possession is not informed user presence

A valid Ed25519 signature proves access to the enrolled private key, not necessarily that the owner personally saw and understood the exact action. A compromised UI could display one envelope while asking the key to sign another digest.

Before decision controls exist, separately select and threat-model a user-presence authenticator. Requirements include:
- an independent trusted confirmation path that displays or otherwise securely binds the exact action/review digest and intended decision;
- explicit user presence or verification, with replay-resistant challenge binding;
- no silent/background signing, model-triggered signing or generic “approve” callback;
- documented key storage, unlock, recovery, revocation and compromised-host assumptions;
- a clear statement of whether the authenticator has a trusted display. A generic security key touch without trusted transaction display must not be described as proof that the owner reviewed the displayed action.

Until this is solved, a signed review challenge is only an additional cryptographic binding layer, not authorization to expose a usable approval UI.

## 6. Adversarial acceptance matrix

- signature valid for a different approval, snapshot, review digest, decision, owner or challenge is rejected;
- stale, expired, future-issued, replayed, malformed, duplicate-key, oversized and unknown-version challenges fail closed;
- owner revoked/re-enrolled between issuance and redemption is rejected inside the decision transaction;
- approval expired, already decided, snapshot changed/corrupt or review envelope altered after issuance is rejected;
- intended decision cannot be changed after signature;
- concurrent redemptions have one winner;
- challenge consumption, approval mutation and audit are atomic under injected failures;
- no challenge payload contains raw preview text, parameters, data scope, credentials, capability, prompt or model output;
- no capability, invocation, outbox or dispatch occurs as a side effect.

## 7. Implementation gates

1. Complete authenticator threat model and select a real user-presence mechanism with an honest trusted-display claim.
2. Define a separate migration and repository transaction; do not alter generic owner-auth challenge semantics.
3. Add strict canonical challenge creation/verification and one-time persistence.
4. Add atomic issue/redeem/decision tests, including concurrency, owner revocation, replay and audit rollback.
5. Bind decision API to the complete verified review envelope, not a caller-provided review digest.
6. Only then design authenticated local IPC and a read-only UI. Keep decision controls absent until the authenticator is proven.

## 8. Explicit non-goals

No approval UI, button, automatic decision, generic remote RPC, HTTP listener, model-controlled confirmation, capability issuance, Outbox, Worker, shell, network, credential or provider/model invocation.


## 10. Critical legacy-path closure requirement

A repository inspection after this design found an important integration constraint:

- The current public repository method `decide_approval(approval_id, decision, principal, now, audit)` directly changes approval state after checking the live owner principal inside `BEGIN IMMEDIATE`.
- It verifies the persisted Action Snapshot binding and writes audit atomically, but it does not require a review envelope, review digest, transaction-specific challenge, or independent user-presence result.
- Therefore, merely adding a new secure challenge method would **not** secure approvals: any caller still able to invoke the existing `decide_approval` method could bypass the new review-bound path.

Before any production challenge implementation is considered complete:

1. Inventory every caller of `decide_approval` and every other approval-state mutation route, including tests, CLI and runtime composition.
2. Refactor the existing low-level SQL mutation into a private transaction helper that accepts only already-verified, transaction-bound decision evidence.
3. Make the public approval decision boundary require the full Core-verified review envelope and one-time authenticator result; do not retain an alternate owner-auth-only approval route.
4. If a migration period is unavoidable, the old method must fail closed for production use, and any test-only bypass must be isolated so it cannot be imported or enabled in packaged runtime.
5. Test direct invocation of the legacy API, alternate mutation paths, stale review, owner revocation, replay and concurrent attempts.

The challenge redemption, live owner-key revalidation, exact review/snapshot revalidation, challenge consumption, approval mutation and audit must remain in one `BEGIN IMMEDIATE` transaction. No decision method may issue capability, create Outbox work or dispatch execution.

This is a design constraint only. No method, migration or runtime behavior was changed.


## 11. Decision API and mutation-path inventory

A source/test scan of the repository's Python files was performed after identifying the legacy-path risk:

- The only `decide_approval(` definition found is `SQLiteRepository.decide_approval` in `jarvis_core/sqlite_store.py`.
- The only direct call sites found are in `tests/test_sqlite_store.py`; no current Core/runtime/CLI production caller was found in the scanned Python tree.
- Direct `UPDATE approvals` statements in `tests/test_approval_review.py` and `tests/test_database_schema.py` are adversarial fixture/tamper/schema-constraint tests, not application decision paths.
- The repository also has `create_bound_approval` and `consume_approval_and_prepare_invocation`; creation and post-approval consumption are separate lifecycle operations. The latter must continue to require a previously approved state and must never be treated as a decision API.
- This inventory does not make the public method safe: external Python consumers or future code could still call it directly. It remains a bypass until its public contract is changed and the tests prove that an owner principal alone cannot decide an approval.

Before implementation, also inventory non-Python integrations and public package exports, then gate or remove the legacy method. Tests that need to exercise the old transaction behavior must be rewritten to use the secure review-bound path or a narrowly isolated repository fixture; they must not preserve a production bypass.


## 12. Public surface and CLI inventory

- `jarvis_core/__init__.py` exports no decision API.
- `jarvis_core/__main__.py` delegates to the read-only diagnostic `runtime.main`.
- `pyproject.toml` exposes only the `jarvis-core = jarvis_core.runtime:main` console entry point.
- The inspected `runtime.py` and `runtime_composition.py` contain no approval decision or owner-auth CLI/runtime route.
- No non-Python integration is present in the scanned repository tree. External consumers remain possible because `SQLiteRepository` is importable from its module.

This narrows the in-repository bypass surface to the repository method and its unit tests, but does not remove the public method's callable status. API closure remains a required implementation gate.


## 13. Repository transaction preflight findings (2026-12-20)

A focused source review of the current owner-auth implementation and approval repository boundary found:

- `issue_owner_auth_challenge` generates a random challenge before opening the write transaction, then uses `BEGIN IMMEDIATE` to re-read the active owner row, insert the challenge and append the mandatory Core audit atomically. This is acceptable for randomness generation outside the lock, provided every security-relevant owner binding is revalidated inside the transaction.
- `redeem_owner_auth_challenge` opens `BEGIN IMMEDIATE`, joins the challenge to the current owner identity row, verifies canonical challenge bytes and the signature against the currently enrolled public key, consumes the challenge exactly once, and writes the outcome audit before commit. Challenge consumption and audit roll back together on failure.
- `AuthenticatedPrincipal` is a short-lived in-memory object. `require_active_owner` checks its Core-created seal, owner binding, expiry, and the live owner key fingerprint/status through the repository connection. Its documentation explicitly requires this check to run inside the same write transaction as a privileged mutation.
- The generic owner-auth challenge payload binds owner ID, challenge ID, nonce and timestamps, but does not bind approval ID, snapshot ID/digest, review digest, intended decision, or the owner-key fingerprint as a signed challenge field. It must not be repurposed as an approval challenge.
- The public legacy `decide_approval` remains an unconditional fail-closed error and must stay that way until a separate authenticated review-bound decision route is safe.

### Required transaction shape for a future decision route

1. Validate input shape and reconstruct only non-authoritative request data before acquiring the write lock; do not accept a caller-provided review digest as proof.
2. Enter `BEGIN IMMEDIATE` before reading approval, snapshot, challenge or live owner identity rows.
3. Rebuild/verify the exact fixture review from the rows read in this transaction; require pending/unexpired approval and exact approval/snapshot/review bindings.
4. Validate the authenticated principal and independently verify the trusted authenticator response against the exact challenge payload, including current owner-key fingerprint/revision and intended decision.
5. Atomically consume the one-time challenge, update approval state, and append the mandatory audit record. Any failure must roll back all three.
6. Do not create capability, invocation, outbox, dispatch or execution side effects in this transaction.

### Open issue: trusted time

Current repository methods receive `now` from their caller. Timezone-aware parsing prevents ambiguous timestamps but does not establish a trusted clock. A future challenge/decision implementation must define a Core-owned clock source, monotonic/UTC handling, rollback behavior and test injection boundary. Expiry must fail closed when clock integrity is uncertain; caller-supplied timestamps alone are not sufficient evidence for a production security boundary.

This is a source-review/design update only. No schema, repository behavior, authenticator integration, or approval mutation was changed.


## 14. Source-bound review implementation update (2026-12-20)

The repository now has a fixture-only source-bound review path:

- `build_echo_approval_review_from_step(repository, approval_id, task_id, step_id, now)` starts one deferred SQLite read transaction.
- Within that same snapshot it reads the current task/request/session/step, parses the current untrusted step proposal, reloads the pending approval, verifies the persisted Action Snapshot and rebuilds the exact Safe Preview.
- It requires the current source identity and session to match the approval/snapshot, and requires the fixed Core fixture catalogue digest. It rejects changed input, changed approval state, changed task/step state, cancellation, corrupt snapshot and unsupported fixture identity.
- `verify_echo_approval_review_from_step_is_current` repeats the same source/approval/snapshot read under one snapshot. It rebuilds at the envelope's original `generated_at` for stable digest comparison, while checking expiry against the current CoreClock time.
- Runtime exposes READY-only `build_echo_approval_review_for_step` and `verify_echo_approval_review_for_step_current`; only approval/task/step IDs and the immutable envelope are accepted. Runtime supplies time from CoreClock.
- The older Runtime facades accepting caller-supplied `CanonicalActionInput` now fail closed with `RUNTIME_APPROVAL_SOURCE_REQUIRED`.
- CI run `50622988599` passed all five jobs.

### Consequence for future challenge transactions

The read-only builder is suitable for display and freshness checks, but its public wrapper starts and commits its own read transaction. A future challenge issue/redeem operation must **not** call that wrapper and then start a separate write transaction.

Instead, the future repository transaction must:

1. Enter `BEGIN IMMEDIATE` first.
2. Reuse the internal in-snapshot source resolver and approval-review builder against that already-held transaction.
3. Revalidate the live owner principal, challenge binding/signature and current approval/snapshot state inside that same transaction.
4. Atomically write challenge consumption/decision/audit as specified above.

This avoids a check-then-write gap between source review and decision. The internal in-snapshot helpers are not a public authorization API; they are only primitives for a future Core-owned repository transaction. No challenge or decision behavior is enabled by this update.
