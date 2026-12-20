# Durable Provider Claim Review Decisions — Design Gate

Status: design only. The current provider claim review snapshot is empty. No durable provider claim review table, mutation API or trusted source-review UI exists.

## Goal

Persist explicit owner decisions for one exact provider claim, without conflating:
- exact source artifact byte integrity;
- publisher signature authenticity;
- provider/publisher identity and scope trust;
- owner claim review;
- final claim projection.

A decision is not proof that the claim is true. It is an auditable owner review of a specific claim excerpt and source location. Final VERIFIED projection still requires all independent gates to pass.

## Exact decision subject

Every review subject is identified by:
- provider ID and service ID;
- evidence ID and evidence revision;
- exact canonical evidence SHA-256;
- claim dimension;
- exact claim digest, computed over evidence digest + dimension + exact statement + source locator;
- source artifact SHA-256 and media type;
- publisher key fingerprint and trust-root revision.

Any change to any bound value creates a different review subject. Reuse of an old decision against a new evidence revision is prohibited.

## Decision vocabulary

Append-only events:
- `accept`: owner accepts the claim for projection, subject to the other independent gates.
- `reject`: owner rejects the claim; projection remains CONTRADICTED/rejected.
- `conflict`: owner records unresolved contradictory evidence; projection is CONFLICTED.
- `revoke`: owner withdraws a prior accept/reject/conflict decision; projection is REVOKED until a new review event supersedes it.

No free-form reason text is stored in the initial version. Use a bounded reason code enum (for example: `source_scope_match`, `source_scope_mismatch`, `ambiguous_wording`, `contradictory_source`, `insufficient_evidence`, `superseded_source`, `owner_withdrawal`). Do not store prompts, source excerpts, full payloads, secrets or arbitrary model text in audit.

A later decision is a new event that references the previous decision ID. Historical rows are never updated or deleted.

## Proposed migration 013

### `provider_claim_review_events`

- `review_event_id` TEXT PRIMARY KEY
- `provider_id`, `service_id`, `evidence_id` TEXT NOT NULL
- `evidence_revision` INTEGER NOT NULL CHECK > 0
- `evidence_sha256` TEXT NOT NULL, lowercase 64-hex
- `claim_dimension` TEXT NOT NULL, CHECK against the current dimension enum
- `claim_sha256` TEXT NOT NULL, lowercase 64-hex
- `source_sha256` TEXT NOT NULL, lowercase 64-hex
- `media_type` TEXT NOT NULL, bounded canonical media type
- `publisher_id` TEXT NOT NULL
- `publisher_key_fingerprint` TEXT NOT NULL, lowercase 64-hex
- `trust_root_revision` INTEGER NOT NULL CHECK > 0
- `decision` TEXT NOT NULL, CHECK in accept/reject/conflict/revoke
- `reason_code` TEXT NOT NULL, CHECK against bounded enum
- `supersedes_event_id` TEXT NULL, self-FK ON DELETE RESTRICT
- `reviewer_owner_id` TEXT NOT NULL, FK to `core_owner_identities`
- `reviewer_key_fingerprint` TEXT NOT NULL
- `reviewed_at` TEXT NOT NULL
- `review_revision` INTEGER NOT NULL CHECK > 0
- `idempotency_key_hash` TEXT NOT NULL UNIQUE (hash only; never persist raw idempotency token)

Indexes:
- exact claim subject + descending review revision;
- evidence ID/revision;
- reviewer owner + timestamp.

Triggers:
- prohibit UPDATE and DELETE;
- require a revoke event to supersede the exact current event for the same claim subject;
- prohibit duplicate review revision for the same exact claim subject;
- prevent self-supersession and cross-subject supersession.

The database cannot validate canonical evidence bytes by itself. The Core must recompute evidence and claim digests from immutable evidence values before entering the transaction and compare all fields against the proposed review command.

### `provider_claim_review_audit`

Append-only metadata-only audit row:
- audit ID, review event ID, owner ID/key fingerprint;
- action/result stable code;
- evidence and claim digests;
- decision/reason code;
- review revision and timestamp;
- correlation ID.

No prompt, source excerpt, raw document bytes, credentials, signature bytes, exception message or arbitrary reason text.

Review event and audit insert must commit in one SQLite transaction. If audit insertion fails, the decision must not exist.

## Transaction protocol

1. Trusted local review UI loads the exact source artifact and displays the full source material plus exact claim excerpt/locator, provider/service/product/account-plan/region scope, validity interval, publisher signature state, key fingerprint and source digest. No truncation or model-generated summary in place of source.
2. UI submits a structured decision with event ID, exact evidence/claim binding, reason code, previous event ID (if any), idempotency token and authenticated owner principal.
3. Core recomputes evidence SHA-256 and claim digest from its immutable evidence object; verifies source artifact receipt and publisher signature result are current; validates allowed dimension and reason code.
4. Repository executes `BEGIN IMMEDIATE`.
5. Inside the transaction, call `require_current_owner(principal, ...)` to validate principal seal, TTL, owner ID, active status and exact live key fingerprint. Never validate before the transaction and rely on that earlier check.
6. Re-read the latest event for the exact claim subject; verify expected previous event ID and monotonically increasing revision. Verify idempotency key has not been used.
7. Insert immutable review event and metadata-only audit row.
8. Commit. Any validation, owner identity, CAS, event insert or audit insert failure rolls back everything.

No filesystem, UI callback, network, signature provider, parser or other external operation may occur while the SQLite write transaction is open. Source bytes and cryptographic receipts are prepared before the transaction and revalidated by immutable digest bindings.

## Snapshot projection

The Core builds `ProviderClaimReviewSnapshot` from the latest event per exact claim subject:
- latest accept -> verified review membership;
- latest reject -> contradicted membership;
- latest conflict -> conflicted membership;
- latest revoke -> revoked membership.

The snapshot is rebuilt from the durable repository, not supplied by model or caller. A stale snapshot revision must be rejected by any consumer that requires current state.

The final projection remains fail-closed:
- accepted review + valid exact artifact receipt + authenticated exact publisher signature -> VERIFIED;
- accepted review without either proof gate -> UNKNOWN;
- reject/conflict/revoke remain their distinct states;
- no review event -> UNKNOWN.

## Required adversarial tests

- Missing/expired/forged principal, wrong owner, revoked owner key and fingerprint mismatch.
- Owner revocation racing review commit: transaction serialization ensures either review commits before revocation or fails after it; never a stale post-revocation commit.
- Evidence revision, evidence digest, source digest, media type, claim text, dimension or locator tampering.
- Wrong provider/service/product/plan/publisher/key fingerprint/trust-root revision.
- Signature or artifact receipt absent, stale or mismatched.
- Duplicate idempotency token, duplicate event ID, stale previous event and concurrent review race.
- Cross-subject supersession and self-supersession.
- Audit insert failure rolls back review event.
- Update/delete attempts fail; revoke cannot erase history.
- One claim's acceptance cannot verify any other claim dimension.
- No model, adapter, browser or provider response can write a review event.
- No network, provider SDK, credential read, model call or dispatch in repository tests.

## Blocking prerequisites

- Trusted complete-source review UI does not exist. Do not accept owner decisions through an untrusted prompt or model summary.
- Publisher key enrollment and independent provider identity confirmation are not implemented; current publisher trust snapshot is empty.
- Source artifact acquisition/origin authentication is not implemented.
- Current projection is a pure diagnostic helper, not a durable trust authority.

Therefore migration 013 and mutation APIs are intentionally not implemented yet. First complete the trusted source viewer and owner review interaction threat model; only then implement this transaction protocol.
