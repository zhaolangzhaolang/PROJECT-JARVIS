# Human-readable Approval Review Envelope V0.1

## Status

Design only. No migration, preview API, UI, approval mutation, credential access, or execution path is introduced by this document.

## 1. Problem statement and current storage gap

The persisted Action Snapshot intentionally stores only `parameters_digest` and `data_scope_digest`; it does not store the original parameter or data-scope values. The approval row also stores digests, not those values. Therefore the current database cannot reconstruct the exact operation arguments or data scope from an approval ticket. A digest proves equality against a candidate; it does not reveal what was approved.

The current Approval Inbox is consequently an integrity-checked metadata projection, not a human-readable action preview. It must never be upgraded into a decision surface by asking a model to summarize the digest or by guessing from skill names, operation labels, or target references.

## 2. Design goals

- Show the owner the exact human-relevant action, target, parameters, data scope, side effects, privacy, risk, reversibility, and expiry before a consequential approval.
- Bind the displayed review to the exact pending approval and immutable Action Snapshot.
- Ensure the preview is derived by trusted Core code from the same canonical action input used to compute the snapshot digests.
- Prevent secret values, credentials, bearer tokens, private keys, prompts, and unrelated user data from entering the preview.
- Fail closed if exactness, safe rendering, field classification, or secret exclusion cannot be established.
- Keep preview generation read-only and separate from owner decision authorization.

## 3. Proposed immutable envelope

A future Core-only builder may return a frozen `ApprovalReviewEnvelope` with a bounded, versioned schema:

### Core-authored binding metadata

- `schema_version`
- `approval_id`, `task_id`, `step_id`, `session_id`
- `snapshot_id`, `snapshot_digest`
- `manifest_digest`, `skill_id`, `skill_version`
- `created_at`, `expires_at`, `generated_at`
- `privacy`, `risk_level`, `reversibility`, `policy_decision`
- `review_digest`

### Human-readable action content

- operation: exact Core-validated operation identifier plus a fixed, reviewed display label;
- target: typed target descriptor, canonical identity, and scope; do not rely on arbitrary free-form target descriptions;
- parameters: ordered typed fields with stable field IDs, canonical values, units, and display values;
- data scope: explicit resource categories, exact resource identifiers or bounded sets/ranges, read/write/delete effects, and exclusions;
- effects: explicit side effects, external recipients/destinations, persistence changes, and reversibility details;
- uncertainty: explicit unknown or unsupported fields, never silently omitted.

Every field must carry a Core-defined provenance/classification tag: `core_verified`, `untrusted_label`, or `redacted_secret`. A skill/model-provided label is always inert untrusted text, not an operation definition or permission. Display labels must come from a fixed Core-owned catalogue keyed by a verified operation identifier; missing catalogue entries are unsupported and fail closed.

The envelope is immutable and canonicalized with strict JSON rules (duplicate keys, NaN/Infinity, unknown schema fields and excessive nesting rejected). Its digest covers every binding field, all typed values, field order, classification, warnings and the exact rendered-text inputs.

## 4. Source-of-truth and capture requirement

The original parameter/data-scope objects are not persisted today. A future implementation must change the prepare/snapshot contract so that the review representation is captured at the same Core-controlled boundary as the action digest:

1. Core resolves the verified Manifest, operation, target, policy, parameters and data scope.
2. Core canonicalizes the exact parameter/data-scope objects once, under strict size/depth/type limits.
3. A typed preview projection is derived from those same canonical objects by a reviewed Core-owned schema. No model-generated summary participates.
4. The canonical raw input is hashed; the preview projection is separately hashed. Both digests are bound to the same snapshot revision.
5. The persisted approval references both immutable digests and the exact snapshot revision.
6. On review, Core reloads the stored safe preview projection, verifies its digest and binding, and rechecks that the approval remains pending and unexpired.
7. Immediately before a decision, Core revalidates the same approval/snapshot/review digest inside the existing authenticated `BEGIN IMMEDIATE` transaction.

Do not re-run a mutable skill to regenerate a preview. Do not regenerate the action from a model plan. Do not accept a caller-supplied preview, digest, display label, or provenance tag as trusted.

### Persistence decision still required

The future implementation must choose between:
- persisting only the safe typed preview projection, while keeping raw action arguments transient until execution; or
- persisting an encrypted, separately access-controlled canonical action payload if exact review requires values that cannot safely be projected.

The first option is preferred. The second requires a separate threat model, encryption-key lifecycle, access boundary, retention policy, crash recovery, and secure deletion review. No plaintext raw parameter/data-scope JSON should be added to SQLite by default.

## 5. Secret and sensitive-field policy

- Credentials, API keys, passwords, private keys, access tokens, session cookies, challenge nonces, capability tokens, and secret references are never rendered.
- A value is not safe merely because it resembles ordinary text. Classification comes from a Core-owned field schema and policy, not model or skill self-attestation.
- Secret fields may be represented only by a fixed marker such as `[secret withheld]`; never include length, prefix, suffix, hash, or a reversible encoding that could leak information.
- Personal/private values must be shown only when the owner must see them to make an informed decision and the display surface is trusted. Otherwise the envelope is not sufficient for approval.
- Redaction must not conceal a decision-critical value, recipient, target, quantity, amount, permission, or destructive scope. If it does, mark the envelope `not_reviewable` and prohibit an approval decision.
- If the system cannot prove that a value is safe to display or safely redacted, fail closed; do not send it to a model for classification.
- No raw prompt, chain-of-thought, provider response, model rationale, or arbitrary exception text is part of the review envelope.

## 6. Human review presentation contract

The UI must render only the immutable Core envelope, not independently interpret action JSON.

Required visible sections:
1. **Action** — fixed operation label and exact operation identifier.
2. **Target** — exact destination/resource identity and scope.
3. **Changes** — each parameter that changes behavior, including quantities, recipients, paths, and destructive flags.
4. **Data access** — what will be read, written, transmitted, deleted, or retained.
5. **Side effects** — external communications, persistence, billing, publication, or other irreversible effects.
6. **Trust and policy** — verified skill/version, Manifest digest prefix, privacy, risk, policy result and snapshot integrity.
7. **Reversibility** — how rollback works, or an explicit irreversible/unknown warning.
8. **Expiry** — absolute timestamp and remaining time, clearly marked as display-only until Core decision.
9. **Redactions/unknowns** — every withheld or unknown field, with a prominent statement if the envelope is not reviewable.

The UI must distinguish Core-authored labels/metadata from inert untrusted labels. No HTML, Markdown, links, scripts, images, embedded documents, remote content, auto-open behavior, or user-controlled formatting. Text is escaped and length-bounded. No “approve” control is shown for legacy-unbound tickets, invalid snapshots, expired tickets, unsupported operations, or `not_reviewable` envelopes.

## 7. Review pinning and decision binding

A review envelope is a read-only snapshot, not authority. It must bind:
- approval ID and current pending status;
- exact snapshot ID and digest;
- exact review digest and schema version;
- authenticated owner identity revision/fingerprint (when decision challenge is issued);
- intended decision and fresh one-time challenge nonce;
- challenge issue/expiry and audience.

Any change to approval status, expiry, snapshot, review content, owner key, or intended decision invalidates the review and requires a fresh envelope/challenge. Core must re-read all live state within the same write transaction as the existing owner-authenticated decision and audit. No UI-side cached state can override Core.

The existing `decide_approval` path currently binds the decision to approval/snapshot and authenticated owner, but does not yet bind a human review digest or independent user-presence proof. Those are separate future changes, not implied by this design.

## 8. Adversarial test matrix

### Integrity and binding
- valid envelope reproduces exact snapshot parameter/data-scope digests;
- changed parameter, data scope, target, operation, manifest, approval, expiry, task, step or snapshot revision changes digest or fails;
- duplicate JSON keys, unknown fields, invalid UTF-8, NaN/Infinity, deep nesting and oversized payload fail closed;
- missing, corrupt, stale, foreign, or mismatched preview projection is never silently omitted;
- approval status/expiry/snapshot changes after display invalidate the decision challenge.

### Secret and privacy handling
- known credential fields never appear in serialized envelope, logs, exceptions or UI output;
- secret value does not leak via prefix/suffix/length/hash/encoding;
- unclassified fields, suspicious secret-like fields and unknown schema versions fail closed;
- redaction of a decision-critical field marks the envelope not reviewable;
- private/local-only data never egresses to a provider as part of preview generation.

### Untrusted content and rendering
- HTML/script/event-handler/Markdown/link/URL payloads display as inert text;
- control characters, bidi overrides, terminal escapes, very long strings and malformed Unicode are safely normalized or rejected;
- model/skill descriptions cannot replace fixed Core operation labels or provenance;
- no remote images, file previews, navigation, script execution or auto-open behavior;
- no exception text, prompt, model rationale, credential or capability appears.

### Authorization and lifecycle
- legacy-unbound, expired, corrupted, unsupported and not-reviewable tickets expose no decision action;
- stale/replayed challenge, changed decision, changed review digest and revoked/replaced owner key are rejected;
- concurrent decision has one winner; audit failure rolls back the decision;
- merely opening/refreshing/closing the preview makes no database writes, audit events, capability, Outbox claim, worker start or network request.

## 9. Acceptance gates

1. Decide the safe-preview persistence format and field-classification schema.
2. Add the preview projection to the Core prepare/snapshot contract without storing plaintext raw arguments.
3. Define fixed operation/target catalogues for the first supported mock operations.
4. Implement strict immutable envelope builder and verifier; no UI yet.
5. Add all adversarial tests above and prove read-only behavior.
6. Extend the authenticated owner challenge to bind review digest, intended decision and fresh nonce; separately prove user presence/verification using a selected authenticator.
7. Design authenticated local IPC and a read-only UI process. Keep decision controls absent until every preceding gate passes.

## 10. Explicit non-goals

No model-generated preview, raw-digest reconstruction, arbitrary action replay, provider/network request, credential display, automatic approval, remote UI, local HTTP listener, generic RPC, browser automation, Worker, shell, capability issuance from preview, or execution side effect.
