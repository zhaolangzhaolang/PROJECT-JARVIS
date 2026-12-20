# Action Snapshot V0.2 — Evidence Binding Design

## Status

Design baseline with pure canonicalization and typed structural-verifier layers implemented (see Section 14). No migration, production evidence resolver, approval decision, capability, Outbox, Worker, IPC, shell, network, provider/model egress, or execution path is added. V0.1 remains unchanged. Legacy V0.1 snapshots are never upgraded by inventing missing evidence.

## 1. Security objective

An Action Snapshot is a Core-authored immutable commitment to the exact proposed action and the authoritative evidence Core evaluated when preparing it. It must make substitution and staleness detectable across review, approval, challenge redemption, and any future dispatch revalidation.

A snapshot is not an approval, capability, permission grant, trusted-display proof, or authorization to execute after authority changes. Every later security boundary must revalidate live state; a matching digest never replaces revocation checks.

## 2. V0.1 gap

The current snapshot binds task/step/session IDs, skill ID/version, manifest digest, operation/target, canonical parameter and data-scope digests, privacy, risk, reversibility, policy decision and timestamp. It does not bind full source versions/input digest, request identity, session lifecycle version, catalogue revision, artifact/provenance/trust-root evidence, owner skill review, active grant set, policy configuration or CoreClock observation.

The current snapshot digest is an unkeyed integrity checksum, not proof of trusted provenance. The fixture echo catalogue digest is not a signed publisher manifest or production registry record.

## 3. V0.2 typed evidence envelope

V0.2 should add one required, typed evidence object to the canonical snapshot payload. Do not use an opaque evidence_digest without the underlying typed references. Unknown fields and unknown section versions fail closed. Identifiers are bounded strings; digests use lowercase sha256:<64 hex>; revisions are positive integers or explicitly versioned strings.

### 3.1 Source binding
- request_id
- task_version and step_version
- step_input_digest: digest of exact stored proposal bytes, not reserialized JSON
- step_idempotency_key_digest, if present
- source_resolver_id and source_resolver_version

Reload task/request/step/session relationships and compare exact IDs and versions. A matching proposal digest does not make proposal data trusted.

### 3.2 Session binding
- session_id
- session_lifecycle_version
- session_status_at_prepare, required to be active
- session_privacy_mode

Values come from the session row in the preparation transaction. Terminal status or lifecycle-version change invalidates subsequent review/decision/dispatch. last_active_at is telemetry, never authorization evidence.

### 3.3 Catalogue and operation binding
- catalogue_schema_version, catalogue_revision and catalogue_digest
- operation_id and operation_entry_digest
- input_schema_digest
- target_resolver_id/version
- preview_renderer_id/version

The catalogue is Core-owned. Proposal and skill metadata cannot supply these values. Operation, target, schema, permissions, privacy, risk and preview labels derive from the exact catalogue entry and its verified-manifest agreement.

### 3.4 Skill package and provenance binding
- skill_id and skill_version
- manifest_digest and artifact_digest
- provenance_record_id and provenance_evidence_digest
- publisher_key_fingerprint
- trust_root_id, trust_root_revision and trust_evidence_digest
- owner_skill_review_id, owner_skill_review_digest and exact approved decision

The preparation transaction reloads referenced records and verifies current status, digest relationships, signature evidence, validity interval and revocation. Cached verified booleans and caller-provided fingerprints are insufficient. Owner review is immutable and bound to the exact manifest, artifact and provenance evidence.

### 3.5 Permission and grant binding
- grant_set_revision
- grant_set_digest
- active_grants array, sorted by stable grant ID; each record contains grant_id, grant_revision, permission_type, canonical_scope_digest, granted_at and nullable expires_at only if expiry is part of the adopted grant contract

Compute the digest over canonical typed grant records, not SQL row order or display strings. Revoked/expired grants are excluded and independently rechecked. An empty set is explicit. Any relevant grant addition, narrowing, revocation, replacement or revision change invalidates the preparation.

### 3.6 Policy binding
- policy_schema_version and policy_revision
- policy_config_digest
- policy_engine_id and version
- policy_decision
- bounded stable policy_reason_codes

Recompute the decision from the exact canonical input, operation entry, verified manifest, active grants, session privacy and policy snapshot. Free-form model rationale is not authoritative. Policy revision/config changes stale the preparation unless exact snapshot applicability is proven.

### 3.7 Core time binding
- clock_id and clock_epoch_id
- wall_time_utc
- clock_health, required healthy
- clock_observation_sequence

A monotonic counter is meaningful only within its clock epoch and cannot be compared across process restarts. Persisted wall time does not replace live CoreClock health checks later.

### 3.8 Canonical action binding

Retain V0.1 action fields and canonical parameter/data-scope digests, operation and canonical target identity, privacy/data classification, risk, reversibility, side-effect classification and policy decision. The same immutable CanonicalActionInput value must feed Policy, snapshot, Safe Preview and review. Never copy raw secrets, credentials, private prompt text or unrestricted proposal JSON into the snapshot.

## 4. Canonical serialization and digest

Define one versioned canonical serializer before implementation. It must reject duplicate keys before object construction, non-finite numbers, invalid Unicode, unknown fields and out-of-range values; use one chosen Unicode normalization policy (NFC normalization or strict rejection); use UTF-8, deterministic object-key ordering, schema-defined deterministic set ordering, fixed-precision UTC RFC 3339 timestamps, integer-only integer fields and no insignificant whitespace.

Use domain separation, for example the literal prefix "jarvis.action-snapshot.v0.2\n", before canonical payload bytes.

snapshot_digest = SHA-256(domain_separator || canonical_snapshot_payload).

This is an integrity identifier, not an authentication signature. Trust comes from Core-controlled construction, transaction boundaries, immutable audit linkage and future independent review/authentication mechanisms. A separate evidence_digest may be derived for indexing, but the verifier must recompute it and the overall snapshot digest; it never replaces typed evidence.

## 5. Persistence and migration

A future additive migration (candidate Migration 014; confirm the actual next migration number immediately before implementation) should preserve V0.1 rows byte-for-byte, add an unambiguous schema/profile discriminator if needed, store the complete canonical V0.2 envelope, and add indexed columns only where safe joins require them. Indexed columns must have parity checks against canonical JSON. Add foreign keys to immutable evidence records where the current schema supports them.

Never backfill V0.1 with guessed provenance, grants, policy, catalogue, session lifecycle or clock evidence. V0.1 remains historical/legacy and is ineligible for production preparation/dispatch. Production preparation writes only V0.2 after every dependency exists.

Migration must be transactional, checksum-pinned, tested on supported SQLite versions and include rollback-on-failure tests. Do not rewrite prior audit history.

## 6. One verifier contract across consumers

Implement a pure V0.2 verifier that validates exact schema/version and canonical serialization, recomputes evidence and snapshot digests, checks internal identity/digest relationships, rejects fixture evidence for production profiles, and returns a typed immutable verified snapshot or stable fail-closed error.

Update every consumer as one coordinated change:

- Approval binding: bind full V0.2 snapshot digest and schema profile; never reconstruct a partial V0.1 binding.
- Approval Inbox: display schema/profile and safe metadata; legacy V0.1 stays visibly legacy and non-reviewable for production.
- Review envelope: bind catalogue/renderer versions, exact preview digest, all decision-critical fields and full snapshot digest. Recompute preview from canonical input; missing/redacted decision-critical fields mean not-reviewable.
- Review challenge: bind review digest, snapshot digest, approval ID, request/task/step/session IDs, session lifecycle version, exact owner principal/key revision, nonce, expiry and one-time state.
- Decision redemption: reload/revalidate every live authority record in the same write transaction as challenge consumption and approval decision. Legacy decision API remains fail-closed.
- Future dispatch/claim: immediately before any capability/Outbox claim, reload task/step/session/registry/trust-root/review/grant/policy evidence and compare with V0.2. Mismatch blocks; never refresh an approval to a new action.
- Audit: record bounded IDs, revisions, digests and stable outcome codes only; never raw private data or secrets.

The snapshot verifier itself never issues authority or mutates storage.

## 7. Freshness and invalidation

Invalidate pending preparation/review and any future bound challenge if task/request/step identity, version, status, cancellation, deadline or exact input bytes change; session becomes terminal or lifecycle version changes; catalogue/entry/schema/resolver/renderer changes; manifest/artifact/provenance/publisher key/trust-root/revocation/owner review changes; relevant grant set/revision/scope/expiry changes; policy revision/config/engine changes; CoreClock becomes unhealthy or a validity boundary is crossed; canonical action/target/privacy/data scope/risk/reversibility/side-effect classification changes; or preview/review schema changes.

Do not invalidate on irrelevant telemetry such as last_active_at. Never auto-reprepare, auto-reapprove or transfer approvals after invalidation.

## 8. Transaction and race requirements

Production preparation uses one BEGIN IMMEDIATE transaction to resolve database-backed evidence, construct the canonical snapshot and append mandatory audit. CoreClock must be healthy before the transaction and rechecked before commit. Signature verification may be bounded local CPU work; no network, package import, filesystem fetch, external model, user interaction or remote call occurs inside the transaction.

At later decision/dispatch boundaries, revalidate live records inside the same transaction that consumes the challenge or changes dispatch state. A preflight SELECT followed by a separate write is insufficient. Expected versions and uniqueness constraints prevent stale writers and duplicate preparations.

## 9. Adversarial acceptance matrix

- Missing, unknown, malformed or mismatched evidence section -> reject.
- Correct digest but mismatched live record -> stale/reject.
- Evidence copied from another skill/session/grant set -> reject.
- Trust root revoked after preparation -> review/decision/dispatch reject.
- Owner review replaced/withdrawn -> reject.
- Grant revoked or scope narrowed between preview and decision -> reject.
- Session closed concurrently with prepare/decision/claim -> serialized outcome; terminal session cannot authorize.
- Step input changed while IDs remain constant -> source digest/version mismatch.
- Catalogue or renderer changed after preview -> stale; no label substitution.
- Legacy V0.1 represented as V0.2 -> reject.
- Fixture catalogue represented as production provenance -> reject.
- Canonicalization ambiguity, duplicate keys, Unicode ambiguity, NaN/Infinity, oversized envelope or unordered set -> reject.
- Audit or snapshot persistence failure -> rollback entire preparation transaction.
- Any verifier error -> no approval decision, capability, Outbox claim, dispatch or execution.

## 10. Implementation sequence and gates

1. Confirm Migration 014 availability and inspect every snapshot/approval/inbox/review/challenge/dispatch consumer.
2. Finalize typed evidence schema and canonical serializer test vectors.
3. Finalize revision semantics for grant sets, policy, catalogue, trust roots and session lifecycle.
4. Implement pure V0.2 types, serializer and verifier with adversarial unit tests only.
5. Add migration/persistence with V0.1 preservation tests.
6. Update approval binding, inbox and review projection together; decisions remain fail-closed.
7. Implement production evidence resolver and atomic preparation only after session lifecycle, catalogue, manifest schema and provenance resolver are implemented.
8. Implement review-bound challenge only after an independent trusted display/user-presence design is selected and reviewed.
9. Add dispatch freshness revalidation only as a separate gated phase; do not enable real execution.
10. Run all five CI jobs and record exact run IDs/conclusions.

## 11. Explicit non-goals

No secret storage, credential resolution, network/provider acquisition, dynamic plugin registration, authenticator selection, approval decision endpoint, capability issuance, Outbox activation, worker process, IPC, shell, real skill execution or external side effect is authorized.

## 12. Decision

V0.2 is an end-to-end typed evidence contract, not a few extra digest columns. Implement the pure schema/verifier first, preserve V0.1 as legacy, and keep all authority-changing and execution boundaries fail-closed until live evidence and independent user-review gates are complete.


## 13. Repository consumer inventory (2026-12-20 source inspection)

The default branch currently has migrations 001 through 013; Migration 014 is therefore the next available sequential number at this inspection point, subject to rechecking immediately before implementation.

The initial consumer inventory confirms that V0.2 cannot be implemented only in action_snapshot.py:

- database/004_action_snapshots.sql: current immutable snapshot table and nullable approval snapshot bindings. Preserve V0.1 rows; design additive profile/evidence storage.
- jarvis_core/action_snapshot.py: V0.1 dataclass, payload digest, approval_binding and verification.
- jarvis_core/sqlite_store.py: _verify_bound_approval_snapshot, approval creation/binding, and consume_approval_and_prepare_invocation. The latter is a security-sensitive approval-consumption/invocation/outbox/capability boundary and must not rely on V0.1 partial binding for any future enabled path.
- jarvis_core/approval_inbox.py: joins snapshot JSON, invokes repository verifier and projects metadata; must distinguish legacy V0.1 from verified V0.2 and never label legacy evidence as production verified.
- jarvis_core/approval_review.py: fixture-only read-only review; must remain fixture-scoped until a V0.2 review projection and live evidence checks exist.
- jarvis_core/action_source.py: fixture-only source resolver; must not silently begin emitting production snapshots.
- jarvis_core/dispatcher.py and runtime composition: future dispatch/claim freshness gates require inventory and tests before any activation.
- tests/test_action_snapshot.py, test_action_source.py, test_action_source_approval_review.py, test_approval_inbox.py, test_approval_review.py and test_runtime_action_source.py are the directly identified test suites; repository-wide references and SQL call sites must be searched again before code changes.

Important finding: the current inbox labels a snapshot "verified" after the existing V0.1 checksum/binding checks. That wording is only V0.1 integrity status and must not be interpreted as production provenance verification. V0.2 should expose separate explicit integrity/profile/evidence states rather than overloading "verified".


## 14. Implementation status update (2026-12-20)

The repository now contains a pure V0.2 canonical serializer, typed structural validator and byte-verification entry point:

- jarvis_core/action_snapshot_v02_canonical.py: deterministic canonical UTF-8 JSON and domain-separated SHA-256 integrity digest.
- jarvis_core/action_snapshot_v02.py: exact typed envelope/section validation, cross-section consistency, canonical grant-set digest verification, per-section evidence digest verification, recursive immutable result, and verify_action_snapshot_v02_bytes.
- Tests: tests/test_action_snapshot_v02_canonical.py and tests/test_action_snapshot_v02_schema.py.

Actions run 50625152672 completed all five jobs successfully for the schema, grant digest and deep-freeze baseline. Per-section digest and byte-verifier additions are newer commits and require their own CI run before they can be considered validated. This implementation status supersedes the earlier design-only status for these pure layers only; all persistence, live evidence authentication, consumer integration and authority-changing gates remain unimplemented and disabled.
