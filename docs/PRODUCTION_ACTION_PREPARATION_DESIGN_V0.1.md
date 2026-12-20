# Production Action Preparation Boundary Design V0.1

## Status

Design-only gap analysis based on the current repository source, migrations, and existing design records. No code, migration, API, UI, approval decision, capability, Outbox, Worker, IPC, shell, network, or execution path is added.

This document defines what must exist before the fixture-only echo source resolver can be generalized to real registered skills.

## 1. Current implementation boundary

The current `jarvis_core/action_source.py` is intentionally fixture-only:

- accepts task_id and step_id;
- reads task/request/session/step in one SQLite read snapshot;
- parses `task_steps.input_json` as untrusted proposal data;
- derives fixed `jarvis.test.echo@0.1`, operation, target, empty permissions, no network/external transfer, and local_only privacy from a Core-owned fixture catalogue;
- builds ephemeral preview and source-bound read-only review;
- does not evaluate production Policy, resolve enabled manifests, read live session grants, persist a new Action Snapshot, or create approvals.

The current `sessions` schema stores source, privacy mode, created_at and last_active_at, but does not define an explicit active/revoked lifecycle status. A production preparation boundary must not invent one or interpret last_active_at as authorization.

The current registry model already separates staged/pending_review from verified/enabled. Provenance evidence, trust-root revocation, and immutable owner skill reviews exist as foundations. Existing docs explicitly state that no production activation API should infer verification from a caller-supplied status.

Session permission grants are stored independently and have grant/revocation timestamps. Policy requires Core-resolved manifest and active grants; proposal-supplied permissions must never be trusted.

## 2. Security objective

Create one Core-owned operation that turns an untrusted task-step proposal into an immutable, reviewable action preparation record only when every authority input is freshly resolved and mutually consistent.

The output is a preparation artifact, not execution authorization. Approval, capability issuance, Outbox claim and dispatch remain separate gates.

## 3. Required authoritative inputs

Within a single consistent database snapshot, Core must load and validate:

1. Task: exact task ID, request ID, status, version, cancellation flag and deadline.
2. Request/session: exact session binding and privacy mode. Session lifecycle must be explicitly defined before production use; no implicit expiry/revocation semantics.
3. Step: exact step ID, task binding, ordinal, skill ID/version, status, input JSON, idempotency key and current attempt/version semantics.
4. Registry: exact skill ID/version, lifecycle enabled, verification verified, manifest JSON and digest, artifact digest, provenance record and owner review binding.
5. Trust roots: signer key still trusted and within validity window; revocation checked in the same transaction.
6. Session grants: only active grants for the exact session; validate scope with typed resource canonicalization and containment, not string-prefix matching.
7. Core policy: immutable policy snapshot/version/digest and current policy settings.
8. Core time: one healthy Runtime CoreClock instant; caller-supplied timestamps are not authoritative.

If any required relation is missing, ambiguous, stale, revoked, malformed, or not verifiable, preparation fails closed.

## 4. Strict proposal parsing

Treat `task_steps.input_json` as untrusted data regardless of actor or persistence.

- Enforce byte, nesting, object-member, array, string and numeric bounds before expensive processing.
- Reject duplicate JSON keys, NaN/Infinity, invalid UTF-8/Unicode, unsupported numeric forms and unknown schema versions.
- Validate against the exact registered manifest input schema.
- Reject caller-supplied authority fields such as permissions, target, operation, privacy, risk, reversibility, policy decision, manifest digest, publisher identity, or approval metadata unless a manifest explicitly defines them as ordinary data fields under a non-conflicting namespace.
- Derive operation and target from Core's operation catalogue plus validated non-authority parameters.
- Canonicalize parameters and data scope once; use the same immutable canonical object for Policy, snapshot and review.
- Never execute/import skill code while resolving or preparing an action.

## 5. Proposed prepare transaction

The production boundary must be a single repository/Core-owned transaction, not a sequence of independently committed lookups.

1. Read one healthy CoreClock instant before entering the transaction; recheck clock health immediately before commit. If health is uncertain, roll back.
2. Begin `BEGIN IMMEDIATE` to serialize preparation against concurrent task, registry, trust-root, grant and policy changes.
3. Reload task/request/session/step and verify exact IDs, states, versions, cancellation and session binding.
4. Strictly parse and validate the untrusted proposal against the exact registered manifest input schema.
5. Reload registry row; require exact version, enabled + verified, manifest digest, artifact digest, provenance ID and immutable owner review all consistent.
6. Revalidate provenance signature evidence and current trust-root state/revocation; never rely only on cached booleans.
7. Load active session grants from SQLite and evaluate typed scope coverage.
8. Resolve operation/target through the Core operation catalogue; build canonical action input.
9. Evaluate Policy using the exact manifest, canonical input, current grants, session privacy and Core policy snapshot.
10. If denied, persist only an allowlisted denial audit as appropriate; do not create an Action Snapshot or approval.
11. If allowed or approval_required, build Action Snapshot from the same exact inputs and digests.
12. Persist the Action Snapshot and mandatory audit atomically. Bind task/step version, manifest/provenance/evidence identity, grant-set digest/revision, policy digest/version, session identity, operation/target and canonical input digests. If schema cannot safely bind these, design a migration first.
13. Commit and return a minimal immutable preparation result. Do not issue a capability, create Outbox work, dispatch, start a Worker, or execute.

No external model, network, filesystem package load, or user interaction may occur while the SQLite write transaction is held.

## 6. Snapshot binding extensions to evaluate

The current Action Snapshot binds task/step/session, skill/version, manifest digest, operation/target, parameter/data-scope digests, privacy, risk, reversibility, policy decision and timestamp.

A production snapshot likely also needs immutable references/digests for:
- artifact digest and provenance record/evidence digest;
- signer key fingerprint and trust-root revision/status evidence;
- owner skill-review ID and decision;
- session grant-set digest or explicit grant IDs/revisions;
- policy configuration digest/version;
- task and step source versions/input digest;
- operation catalogue schema/version.

Do not add fields mechanically. First define canonical serialization, migration compatibility, snapshot verification, approval binding, inbox projection, review envelope and dispatch revalidation together. A partial binding creates misleading confidence.

## 7. Session lifecycle blocker

The existing session schema has no explicit active/revoked state, expiry, or owner-controlled closure. `last_active_at` is telemetry, not a security lease.

Before production preparation, define:
- session lifecycle states and allowed transitions;
- explicit close/revoke semantics;
- inactivity/absolute expiry policy if required;
- how revocation invalidates outstanding preparations, approvals and grants;
- atomic audit and race behavior;
- migration/backfill policy for legacy sessions.

Until then, production authorization must not assume that a session is active merely because its row exists.

## 8. Adversarial acceptance matrix

- Task, step, request or session identity mismatch -> reject.
- Task/step version changes or cancellation racing preparation -> one serialized outcome; stale caller cannot overwrite.
- Session closed/revoked/expired -> reject; no implicit grace.
- Skill staged, disabled, revoked, pending review or version changed -> reject.
- Manifest/artifact/provenance/owner-review digest mismatch -> reject.
- Trust root revoked or validity expired between prior read and preparation -> reject in transaction.
- Grant revoked, narrowed, replaced or from another session -> reject.
- Path/URL/resource traversal or ambiguous canonical target -> reject.
- Proposal includes forged permissions/operation/target/privacy/risk/approval fields -> reject.
- Duplicate keys, oversized/deep JSON, NaN/Infinity, invalid Unicode, schema mismatch -> reject.
- Policy config changed or clock unhealthy -> reject/rollback.
- Audit/snapshot insert failure -> rollback all writes.
- Concurrent prepare attempts -> unique/idempotent result or explicit conflict; no duplicate snapshots/audits.
- Any preparation outcome -> no capability, Outbox, Worker, IPC, shell, network or execution side effect.

## 9. Implementation gates

1. Define and migrate explicit session lifecycle.
2. Define production operation catalogue and manifest input schema contract.
3. Complete typed resource canonicalization and scope containment for every supported permission type.
4. Define one canonical provenance/owner-review/trust-root evidence resolver.
5. Define expanded Action Snapshot schema and all dependent verifier/review/approval/dispatch changes.
6. Implement repository transaction with concurrency, revocation and rollback tests.
7. Add Runtime READY/CoreClock facade that accepts only task_id/step_id and no caller authority inputs.
8. Keep approval decision API fail-closed and all execution paths disabled.

## 10. Decision

The next implementation should not generalize the current fixture resolver directly. The first production prerequisite is the session lifecycle contract and operation catalogue/input schema contract. Once those are defined, the Action Snapshot binding migration can be designed as a coherent end-to-end change.

Until all gates pass, the fixture-only echo path remains the only supported action-source preparation example.
