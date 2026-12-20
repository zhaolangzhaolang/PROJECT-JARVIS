# Migration 014 — V0.2 Evidence Foundations (Design Only)

Date: 2026-12-20  
Status: proposal; NOT implemented or applied. Migration number 014 is next only while migrations 001–013 remain the latest on the default branch. Recheck immediately before implementation.

## 1. Goal

Add the minimum Core-owned, revisioned records required for a future production Action Snapshot V0.2 resolver. Preserve every existing V0.1 snapshot and all existing audit records byte-for-byte. Legacy rows must not be upgraded by pretending their history is known.

This migration alone must not enable production action preparation, approvals, capability issuance, Outbox claims, dispatch or execution.

## 2. Legacy treatment: unknown is not active

Existing rows lack sufficient lifecycle/revision history. Proposed explicit legacy values:

- Existing sessions: lifecycle_status = legacy_unknown, lifecycle_version = 0.
- Existing task steps: proposal_revision = 0.
- Existing session grants: revision = 0.
- Existing trust roots: revision = 0.

V0.2 production preparation must reject these legacy values. New Core-created records start with the defined non-legacy baseline (normally revision/version 1). A future owner-controlled re-enrollment/re-issuance path may create new evidence; migration must not silently bless old rows.

## 3. Proposed additive changes

### 3.1 Session lifecycle

Add sessions.lifecycle_status with a closed enum (active, closed, revoked, legacy_unknown) and lifecycle_version >= 0. Existing rows backfill to legacy_unknown/0. New session creation explicitly inserts active/1. Lifecycle transitions are Core-owned, atomic, audited and increment lifecycle_version exactly once. No API may reactivate a terminal session; create a new session instead.

### 3.2 Task-step proposal revision

Add task_steps.proposal_revision >= 0. Existing rows backfill to 0. New task-step proposals start at 1. Increment only when proposal identity/content changes (input_json, skill_id, skill_version, idempotency key); ordinary state/attempt/result transitions do not change the proposal revision. This separates the exact proposal version from the task workflow version. Update all mutation call sites and tests before enabling V0.2 resolution.

### 3.3 Session permission grants

Add revision >= 0 and nullable expires_at. Existing grants backfill to revision 0 and no invented expiry. New grants start at revision 1. Grant identity/scope/issued-at fields are immutable; revocation is one-way and audited. Expiry is fixed at grant creation and cannot be extended in place; replacement requires a new grant ID. Active-set digest is computed from sorted canonical active grant records, not SQL row order.

### 3.4 Publisher trust-root revision

Add revision >= 0. Existing roots backfill to 0. New enrollment starts at 1. Trust-root identity/public-key fields remain immutable. A one-way revocation increments revision once; revoked roots cannot be reactivated. The verifier still checks current status, validity interval and revocation events; revision is not a substitute for signature verification.

### 3.5 Core operation catalogue

Add immutable, versioned catalogue header and entry tables. Each catalogue revision binds schema version, ordered operation entry digests and a canonical root digest. Entries bind operation ID, input schema digest, target resolver ID/version, preview renderer ID/version, permissions, privacy/data classification, risk, reversibility, side-effect class and dispatch eligibility. Catalogue content is Core-authored; models and skill packages cannot register or mutate entries. Updates create a new revision; old revisions remain available for audit.

No production entry is eligible until the manifest agreement and safe-preview renderer are independently validated. The inert echo fixture remains explicitly fixture-only.

### 3.6 Policy configuration revision

Add immutable Core policy revision records containing schema version, canonical policy configuration JSON/digest, engine ID/version and creation metadata. Updates create a new revision; no in-place edits. Policy decisions must be recomputed from the exact canonical action, catalogue entry, manifest, session and active grants. Model rationale is never policy evidence.

### 3.7 CoreClock

Do not persist monotonic counters as globally comparable values. Capture the live process epoch, wall time, health and observation sequence in the in-memory preparation context. Recheck CoreClock health/epoch before transaction commit. Persist only the exact snapshot observation as immutable evidence.

## 4. Required code changes in the same implementation phase

- Add an explicit session creation/lifecycle repository API; no direct session table writes.
- Update task-step create/update methods so proposal_revision is controlled by Core and cannot be supplied by a model.
- Update grant creation/revocation APIs and every query that defines active grants; expiry must be checked at prepare and every later decision/claim.
- Update trust-root enrollment/revocation to maintain revision and append-only events.
- Add Core-owned catalogue and policy snapshot loaders with canonical digest verification.
- Add migration checksum, rollback, legacy backfill, trigger and concurrency tests.
- Keep all writes within short BEGIN IMMEDIATE transactions; do not call a model/network/skill while a transaction is open.

## 5. Compatibility and rollout

1. Apply migration additively; never rewrite V0.1 snapshot JSON or digest columns.
2. Existing sessions/steps/grants/trust roots remain explicitly legacy and V0.2-ineligible.
3. Deploy repository APIs and tests before any V0.2 production resolver.
4. Add read-only live evidence loader and independent provenance signature verification.
5. Add production snapshot construction only after all evidence records and revision semantics are available.
6. Update Approval Inbox to report separate schema profile, integrity, evidence-authentication and freshness states.
7. Keep legacy approval decision API fail-closed and do not activate dispatch.

## 6. Acceptance criteria

- Migration rollback leaves schema and rows unchanged on every injected failure.
- Legacy values are exactly unknown/0; no fabricated active status or revision.
- New sessions/steps/grants/trust roots receive explicit baseline version 1.
- Session terminal transitions and trust-root revocation are one-way.
- Proposal revision changes only for proposal content/identity changes.
- Grant replacement, expiry and revocation alter active-set digest and invalidate pending evidence.
- Catalogue/policy revisions are immutable and independently digest-verified.
- Concurrent update/revocation cannot race a V0.2 preparation snapshot.
- V0.1 rows and legacy approvals remain unchanged and ineligible for new production authorization.

## 7. Non-goals

No Migration 014 SQL is created here. No session is reactivated, no grant is reissued, no trust root is enrolled, no production catalogue is enabled, and no approval/dispatch/execution path is opened.


## 8. Repository write-callsite inventory (read-only audit, 2026-12-20)

A source-level audit of the default-branch Python tree and the complete `jarvis_core/sqlite_store.py` found the following current production repository write surface. This inventory is a gate for implementation, not permission to alter the schema.

| Evidence table | Production write paths observed | Gaps / implications |
|---|---|---|
| `sessions` | No production INSERT/UPDATE/DELETE path found in Core Python. Session rows are inserted by test setup only. | A session creation/lifecycle repository API does not currently exist. Migration 014 cannot rely on an already-defined production creation contract. |
| `task_steps` | Existing repository updates only workflow status/timestamps: dispatch changes ready→running; crash recovery changes running/verifying→interrupted/unknown. | No production step-proposal INSERT or proposal-content UPDATE API was found. Existing INSERT statements are test fixtures. A Core-owned task/step proposal creation API and explicit mutation boundary must be designed before revision semantics can be enforced. Status/recovery writes must not increment proposal_revision. |
| `session_permission_grants` | Repository methods create grants and revoke them; both are audited in the same transaction. | Creation currently has no expiry parameter/revision; active-grant readers filter only `revoked_at IS NULL`. Every reader and dispatch revalidation path must be updated to apply expiry and bind the new revision. |
| `skill_trust_roots` / `skill_trust_root_events` | Repository enrollment inserts a trusted root and an append-only `trust_root.added` event. | No repository-owned trust-root revocation UPDATE/event API was found in the audited Core source; schema-level one-way trigger exists. A Core-owned revocation method and event contract are required before adding revision. |
| `skill_registry` | Provenance verification may stage a new row, then attach artifact/provenance and set verification status; a separate staged-manifest registration path inserts a row. | These are distinct creation paths and must both assign any new immutable revision fields consistently. The verified update is a provenance transition, not an operation-catalogue revision. No production operation-catalogue API exists. |
| `skill_provenance_records` | Inserted by the verification flow. | Append-only evidence; no update/delete path observed. Signature and trust-root state still require independent live verification. |
| `skill_owner_reviews` | Inserted once by owner review flow, with uniqueness preventing a second review for the same provenance. | Append-only evidence; no update/delete path observed. |

### Additional read-path findings

- Active grants are read in at least three places: dispatch-time snapshot revalidation, the public active-permissions reader, and the capability/dispatch revalidation path. All currently use revocation-only filtering; expiry and revision must be consistently applied.
- Trust-root lookup currently selects identity, key material, validity interval and status. The live evidence loader must read root revision and revocation events in the same SQLite snapshot.
- Task-step workflow transitions are not proposal mutations. Proposal revision must remain stable across dispatch and crash-recovery status changes.
- Test fixtures directly insert sessions, task steps, registry rows and grants. Tests must be migrated to distinguish legacy rows (revision/version zero) from new Core-created records (version one); fixture SQL is not a substitute for production repository APIs.

### Audit boundary and next implementation gate

This was a static source and schema inspection, not a claim that every dynamically assembled SQL statement or external caller has been exhaustively proven absent. Before Migration 014 SQL is authored, complete a focused call graph review of the public repository methods and their callers, then specify the missing session and task/step creation APIs plus trust-root revocation semantics. Do not infer that absent APIs can be replaced by direct SQL in tests or UI code. No Migration 014 SQL has been created or applied.


## 9. Missing repository API contracts (design gate, not implementation)

The schema and repository audit confirms that the next work is not merely adding revision columns. The missing write APIs must be specified first so no caller can bypass the new evidence model.

### 9.1 Session creation and lifecycle

Proposed Core-only repository surface:

- `create_session(...)`: validate the allowlisted source and privacy mode; insert the session and its initial lifecycle evidence atomically. The API must not accept a caller-supplied lifecycle revision or a pre-verified state.
- `get_session_evidence(session_id=...)`: return the exact persisted lifecycle state and revision for snapshot preparation.
- `touch_session_activity(session_id=..., observed_at=...)`: update activity time only while the session is active; this is not a lifecycle transition and must not increment lifecycle revision.
- `transition_session_lifecycle(session_id, expected_revision, target_state, actor, observed_at, audit)`: compare-and-swap a one-way transition, append its event/audit in the same transaction, and reject reactivation or stale revisions.

Migration representation: `lifecycle_status` plus `lifecycle_revision`. Existing rows become `legacy_unknown/0`; new Core-created sessions start `active/1`. Terminal transitions are one-way. Exact terminal state vocabulary, expiry policy, and audit actor contract must be finalized alongside the API tests. A legacy row is not silently upgraded to active merely because it exists or has a recent `last_active_at`.

### 9.2 Request/task/step proposal creation

Proposed Core-only repository surface:

- `create_request_task(...)`: one atomic transaction creates the request, task, and complete ordered initial step proposal, plus the initial task event and required audit. It validates session lifecycle/privacy state and rejects duplicate request/task/step identities.
- `replace_step_proposal(..., expected_proposal_revision, ...)`: compare-and-swap replacement of proposal identity/content only while the task is in an allowed pre-execution state. It binds a new immutable proposal payload and increments `proposal_revision` exactly once.
- `get_step_proposal_evidence(step_id=...)`: return the canonical proposal fields and revision used by V0.2 snapshot preparation.

Newly created steps start at `proposal_revision=1`; existing rows migrate as revision 0 (legacy unknown). Only changes to `skill_id`, `skill_version`, `input_json`, or `idempotency_key` increment the proposal revision. Status, attempt count, result, and workflow timestamps never do. Proposal replacement must not be available once execution has started or after approval/snapshot binding has occurred; any future re-planning after that point must create a separately identified proposal lineage rather than silently rewriting an approved step.

The initial create transaction must not call a model, network service, plugin, or skill. Planning/model output must first return to Core as untrusted data, pass Core validation and policy, then be persisted through the same API.

### 9.3 Trust-root revocation

Proposed repository surface:

- `revoke_skill_trust_root(key_id, expected_revision, revoked_by, now, audit, evidence)`: in one short transaction, verify current trusted status and exact revision, change status to revoked, increment root revision, append exactly one `trust_root.revoked` event bound to that revision, and append the mandatory audit.
- `get_skill_trust_root_evidence(...)`: return the root, revision, and ordered immutable event history for cryptographic/live trust evaluation.

Newly enrolled roots start at revision 1; existing roots migrate to revision 0. Public key, publisher identity, algorithm, fingerprint, validity interval and creation identity are immutable. Revocation is one-way; a replacement key is a new root identity. Trust-root event records should carry the resulting root revision, with a uniqueness constraint on (key_id, root_revision), so concurrent/replayed revocations cannot create ambiguous history. The current `add_skill_trust_root` path must be updated to write revision 1 and the matching `trust_root.added` event.

### 9.4 Grant expiry and revision semantics

The existing grant API is already Core-owned, but its contract must be tightened:

- Grant creation requires an explicit, validated expiry (or an explicit documented non-expiring grant type; no implicit null-to-infinite conversion).
- New grants start at revision 1; existing grants migrate to revision 0 and retain no invented expiry.
- Revocation is a one-way revision increment and is recorded in the same transaction as audit.
- Every active-grant reader and dispatch revalidation query must enforce both `revoked_at IS NULL` and `(expires_at IS NULL OR expires_at > observed_at)`, while excluding legacy revision-0 grants from production authorization until an explicit re-consent/upgrade flow is defined.
- A grant replacement is a new grant ID, never an in-place permission/scope/expiry mutation.

### 9.5 Cross-cutting API and test requirements

Before writing Migration 014 SQL, the implementation proposal must map every public write API to its callers and cover:

1. Legacy revision-zero rows are preserved and are not treated as fresh verified evidence.
2. All new Core-created rows carry revision one and complete evidence.
3. Compare-and-swap rejects stale session, proposal, grant and trust-root revisions.
4. Rollback leaves both primary rows and event/audit rows unchanged after injected failures.
5. Concurrent duplicate transitions/revocations have exactly one winner.
6. Task-step status/recovery writes do not increment proposal revision.
7. Every grant read path applies the same expiry/revocation/legacy rules.
8. Trust-root revocation and provenance verification cannot race into a falsely current trust decision; the evidence loader reads a consistent SQLite snapshot and rechecks the trust-root revision before commit.
9. No external/model/provider/skill calls occur while a SQLite transaction is open.
10. V0.1 snapshot and receipt bytes remain unchanged; no migration backfills fabricated provenance, expiry, lifecycle, or revision history.

No SQL migration or runtime API implementation is authorized by this design note. The next gate is to inspect each caller and test fixture against these contracts, then produce a reviewed migration/test matrix.


## 10. Migration/test matrix draft

This matrix is the current implementation checklist. It intentionally does not prescribe final SQL types/default expressions until migration rollback and SQLite compatibility tests are prepared.

| Area | Migration data model | Repository write changes | Read/verification changes | Required tests |
|---|---|---|---|---|
| Session | lifecycle status + lifecycle revision; legacy rows legacy_unknown/0, new rows active/1 | create session; touch activity without revision change; CAS terminal transition with event/audit | V0.2 loader accepts only explicitly active, non-legacy session and binds lifecycle revision | legacy preservation, valid creation, forbidden legacy authorization, one-way transition, stale CAS, concurrent transition, audit rollback |
| Request/task/step | proposal_revision on steps; legacy rows 0, new steps 1 | atomic request/task/ordered-step creation; CAS proposal replacement | snapshot loader reads exact canonical proposal and revision; rejects legacy revision 0 for new V0.2 production preparation | atomic rollback across request/task/steps/events/audit, duplicate identity, ordered ordinals, stale CAS, proposal mutation increments once, status/result/recovery does not increment |
| Permission grant | explicit expiry + grant revision; legacy revision 0 and expiry unknown | require explicit expiry/non-expiring classification; revoke increments revision; replacement gets new ID | every active-grant query uses one shared predicate and exact observed time; legacy revision 0 excluded from new authorization | expiry boundary, timezone validation, revoked/expired/legacy exclusion, all read-path parity, CAS, replacement, audit rollback |
| Publisher trust root | root revision + event root revision; existing roots/events revision 0, new enrollment revision 1 | enrollment writes revision 1; CAS revoke increments once and writes event + audit atomically | trust resolver reads root and complete ordered events in one read snapshot; verifier rechecks revision before accepting evidence | immutable identity, one-way revoke, event uniqueness/order, replay/concurrency, stale revision, provenance/revocation race, rollback |
| Operation catalogue | immutable catalogue revision and canonical digest, immutable entries | Core-owned seed/install/replace API only; no model/UI writes | loader binds exact operation, schema, resolver, preview, permissions, risk and eligibility revisions | duplicate IDs, digest mismatch, immutable old revision, unknown operation rejection, revision race |
| Policy | immutable policy revision, engine identity and canonical config digest | Core-only policy publication; no in-place edits | snapshot preparation binds exact policy revision and rechecks before commit | canonical digest, engine identity, old revision retention, stale policy, fail-closed unknown policy |

### Migration safety and ordering notes

- Existing sessions, grants, trust roots, trust-root events and task steps must be explicitly tagged as legacy revision zero. A SQL default of revision one would silently misclassify historical rows and is forbidden.
- For SQLite ALTER TABLE constraints/defaults, test the exact supported SQLite versions in CI before choosing NOT NULL/CHECK clauses. Backfill only the explicit legacy sentinel values; do not infer missing history.
- New session/task/grant/trust-root repository APIs should be implemented with unit tests before switching production callsites. Migration and API changes should land in small reviewable commits with CI green between schema and callsite changes.
- Operation catalogue and policy persistence require separate new tables and canonical formats; they cannot be represented by a synthetic revision column on unrelated existing rows.
- The V0.2 production preparation entry point remains disabled until all live evidence loaders, revisions, trust verification, and final transactional rechecks exist. The pure byte verifier remains a structural integrity verifier only.



## 11. Concrete repository method and caller map (read-only follow-up, 2026-12-20)

The focused review of `SQLiteTaskRepository` and the directly related test files narrows the earlier inventory to these exact methods and SQL sites.

### 11.1 Session and task/step

- `SQLiteTaskRepository` has no session create, lifecycle-transition, or session-evidence method. No production Core session INSERT/UPDATE/DELETE was found in the inspected repository.
- The repository has no task/step proposal creation or replacement method. `task_steps` references in production repository code are reads plus workflow-state transitions:
  - schedulability/claim/step lookup paths around lines 192–486;
  - dispatch claim updates a ready step to running around line 692;
  - crash recovery updates step status to interrupted/unknown around lines 1175–1184;
  - invocation preparation reads proposal identity around lines 1513 onward.
- These status/recovery mutations must preserve proposal_revision. Existing direct INSERTs in `tests/test_sqlite_store.py` are fixtures, not production API coverage.
- `persist_action_snapshot` (around line 1273) currently checks task/step/session ownership in its transaction but does not establish a production session lifecycle or step proposal revision. It cannot be treated as the missing source-evidence loader.

### 11.2 Permission grants: exact write and read sites

- Writes: `grant_session_permission` (around line 2446) inserts a grant and mandatory audit in one transaction; `revoke_session_permission` (around line 2476) revokes an active grant and writes its audit atomically. Neither accepts/updates a revision or expiry.
- Direct active-grant reads identified in `sqlite_store.py`:
  1. `claim_next_outbox` (around line 616) reads all session grants with `revoked_at IS NULL` and uses them during dispatch-time permission revalidation.
  2. `get_active_session_permissions` (around line 2512) returns grants filtered only by `revoked_at IS NULL`.
- The earlier broad inventory described “at least three” read locations. The exact SQL scan of this file found two direct grant-table SELECTs; any additional reader outside this file remains to be searched before implementation. These two paths must share the same expiry/revision/legacy predicate and exact CoreClock observation. The Outbox claim path is especially sensitive: no revision-zero legacy grant may authorize a newly versioned action.
- Direct grant INSERTs/updates in tests are fixture and negative-test setup. Tests call the repository write methods, but no production service-level caller was identified in the inspected dispatcher/action-source files.

### 11.3 Publisher trust roots and provenance ingestion

- `add_skill_trust_root` (around line 1794) is the sole Core repository enrollment method found. It inserts the root and `trust_root.added` event plus mandatory audit atomically. It currently writes no root revision or event revision.
- `get_skill_trust_root` (around line 1844) reads the root identity/key/validity/status but no revision or event history.
- `ingest_verified_skill_artifact` (around line 1858) reads the trust root before package inspection, then starts `BEGIN IMMEDIATE`, re-reads the root and re-verifies the signature before persisting provenance. This is a useful existing race-resistant shape, but it currently rechecks key identity/status/signature without an explicit root revision or ordered revocation-event binding. Migration/API work must add revision comparison and event-history validation without moving ZIP inspection or other expensive work inside the write transaction.
- No Core-owned trust-root revoke method was found. The test suite uses direct SQL to simulate revocation and trigger protections; that is not an acceptable production revocation API.
- `record_skill_owner_review_as_owner` / `_record_skill_owner_review` (around lines 2272–2295) append one immutable owner review bound to exact provenance and registry digests. `get_skill_owner_review` is read-only.
- `stage_skill_manifest` (around line 2407) is the first registry insertion path. `ingest_verified_skill_artifact` (around lines 1956–2014) is the second registry path: it may insert a staged registry row or bind provenance to an existing matching staged row. Both paths need consistent registry revision semantics if such a revision is introduced; do not confuse registry state changes with trust-root revisions.
- Tests in `tests/test_artifact_ingestion.py` exercise enrollment/ingestion and use direct SQL for revocation simulation. Tests in `tests/test_sqlite_store.py` cover grant and staged-manifest methods plus schema triggers.

### 11.4 Event and audit helpers

- `append_event` / `_insert_task_event` and `append_audit` / `_insert_audit` are generic persistence helpers. New session lifecycle and trust-root revision events must be written inside the same transaction as the corresponding state transition; calling the standalone append methods afterward would break atomicity.
- The new APIs must validate event identity/revision and mandatory audit binding before commit. Event IDs and revision uniqueness must make duplicate/replayed transitions fail closed.

### 11.5 Remaining audit boundary

This pass inspected the complete `sqlite_store.py`, `dispatcher.py`, `action_source.py`, `tests/test_sqlite_store.py`, and `tests/test_artifact_ingestion.py`, plus the repository tree. It did not prove the absence of dynamic SQL or external integrations in every module. Before schema implementation, perform a repository-wide search for direct table references and for wrappers/callers of the repository methods, then review the migration runner's supported SQLite versions and transaction semantics. No Migration 014 SQL or runtime API implementation has been created.


## 12. Migration runner and SQLite compatibility review (read-only, 2026-12-20)

The production migration runner in `jarvis_core/sqlite_store.py` was reviewed together with the migration tests and schema package.

- `connect_database` enables and verifies foreign keys, sets a 5-second busy timeout, and requires SQLite JSON support via `json_valid('{}')`.
- `apply_migrations` sorts by version, rejects duplicate/non-positive versions and gaps, verifies the exact SHA-256 checksum of already-applied SQL, and applies each migration in its own `BEGIN IMMEDIATE` transaction. Each SQL statement is executed individually using `sqlite3.complete_statement`; `executescript` is deliberately not used.
- A failed statement rolls back that migration's DDL and metadata. This is atomic failure rollback, not a post-deployment downgrade mechanism. Migration 014 must therefore be additive and must not rely on a destructive down-migration.
- The runner's migration transaction is per migration, not across the entire pending migration list. If a later migration fails, earlier newly applied migrations remain committed. The implementation rollout must account for this and avoid a multi-version change whose intermediate state is unsafe.
- Existing tests cover checksum drift, contiguous version enforcement, idempotent application, and rollback of DDL when a migration statement fails. The dedicated repository test uses the production runner; `tests/test_database_schema.py` also contains a separate helper for isolated schema tests, so Migration 014 runner guarantees must be tested through `apply_migrations` itself.
- The project declares Python `>=3.12`, but the reviewed package metadata does not declare a minimum SQLite library version. CI and deployment runtime SQLite versions must be measured explicitly before choosing ALTER TABLE/CHECK/trigger syntax or relying on newer SQLite features.
- The migration runner requires JSON1 and foreign keys, but it does not explicitly check a SQLite version number. Do not invent a minimum version from the Python requirement.
- Existing migration 007 already enforces one-way trust-root revocation and append-only trust-root events. Migration 014 must preserve those triggers and add revision/event binding without weakening identity immutability.
- No schema change was made in this review. Before authoring Migration 014, add a CI test that records `sqlite3.sqlite_version` on each supported runner and executes the exact migration/rollback/concurrency tests using the production runner.


## 13. CI SQLite measurement and additive schema candidate (2026-12-20)

### 13.1 Measured runner evidence

- The first run with the reporting step, Actions `50627567684`, recorded Linux Python `3.12.16` and SQLite `3.46.1`. All five jobs in that run subsequently completed successfully.
- Inspection of that run's Windows job logs showed that the Windows-native job did not yet contain the reporting step. The workflow edit initially instrumented only the Linux test job; this was corrected in commit `4069da23b88a188b36c6257d9db0f839808415e0`.
- Therefore the Windows SQLite version is still unmeasured. The next CI run must confirm that both `test` and `windows-native` print their runtime versions before compatibility can be finalized.
- The Linux measurement establishes one known-good baseline only; it is not a project-wide SQLite minimum-version declaration.

### 13.2 Candidate additive columns

The following is a schema candidate, not executable SQL. All existing records must remain explicitly legacy/inert; no historical lifecycle, proposal, grant expiry, or trust-root revision is synthesized.

| Table | Candidate columns | Existing-row interpretation | New Core write |
|---|---|---|---|
| `sessions` | `lifecycle_state TEXT NOT NULL DEFAULT 'legacy_unknown'`; `lifecycle_revision INTEGER NOT NULL DEFAULT 0` | `legacy_unknown/0`; row existence does not mean active | Explicit `active/1` |
| `task_steps` | `proposal_revision INTEGER NOT NULL DEFAULT 0` | Revision 0; current proposal is not retroactively declared versioned | Explicit revision 1 on Core-created step |
| `session_permission_grants` | `grant_revision INTEGER NOT NULL DEFAULT 0`; `expires_at TEXT NULL` | Revision 0 and no invented expiry; excluded from new V0.2 authorization pending re-consent | Explicit revision 1; expiry required except for a separately defined, allowlisted non-expiring permission class |
| `skill_trust_roots` | `root_revision INTEGER NOT NULL DEFAULT 0` | Revision 0; current status remains subject to existing one-way revocation trigger | Explicit revision 1 on enrollment |
| `skill_registry` | `registry_revision INTEGER NOT NULL DEFAULT 0` | Existing rows revision 0; no synthetic verification/review history | Explicit revision 1 on new staging, and CAS increment for permitted state/binding transitions |
 
The exact column names and whether registry revision is needed for V0.2 source evidence remain subject to the final source-binding contract. Do not introduce a generic `updated_at`-derived revision.

### 13.3 Candidate append-only versioned evidence tables

Prefer dedicated immutable tables for operation catalogue and policy revisions rather than mutable singleton rows:

- `core_operation_catalogue_revisions`: revision ID, monotonically assigned catalogue revision, canonical document bytes/digest, schema version, created-at, Core actor; unique revision and digest.
- `core_policy_revisions`: revision ID, monotonically assigned policy revision, canonical policy bytes/digest, policy-engine identity/version, created-at, Core actor; unique revision and digest.
- Update/delete rejection triggers; inserts only through Core repository methods with mandatory audit. Catalogue entries bind operation ID, input-schema digest, target resolver, preview renderer, permissions, classification, risk, reversibility, side effects and dispatch eligibility.
- Snapshot preparation must bind the exact catalogue and policy revision IDs/digests. A catalogue/policy revision is not valid merely because a row exists; the Core loader must validate canonical bytes and supported engine/schema identity.

### 13.4 Candidate indexes and transactional invariants

- Grant lookup: `(session_id, revoked_at, expires_at, grant_revision)`; query must use the exact CoreClock observation and the same predicate in both dispatch revalidation and public active-permission reads.
- Trust-root event history: unique `(key_id, root_revision)`, plus ordered lookup `(key_id, root_revision)`; root mutation and matching append-only event plus audit are one transaction.
- Step proposal lookup: `(step_id, proposal_revision)` only if a separate immutable proposal-history table is chosen. If only the current proposal row is retained, use CAS on `proposal_revision` and include the exact proposal digest in snapshot evidence.
- Session lifecycle transitions: conditional update on expected revision, one-way terminal transition, lifecycle event and audit in one transaction.
- Do not use timestamps as revision counters. Use explicit integer revisions and compare-and-swap row counts.
- No network, model, skill, ZIP inspection, filesystem I/O, or provider call may occur while these write transactions are open.

### 13.5 Open decisions before SQL authoring

1. Confirm the Windows runner's SQLite version after commit `4069da2`.
2. Decide whether proposal history is required for audit/review or whether current-row CAS plus snapshot digest is sufficient. The latter cannot reconstruct old proposals after replacement.
3. Finalize the exact session lifecycle vocabulary and whether idle timeout is a terminal state or a separate expiration rule.
4. Define the narrow allowlist, if any, for non-expiring grants; otherwise make `expires_at` mandatory for all new grants.
5. Decide whether `skill_registry.registry_revision` is an evidence revision or whether immutable registry state events are required.
6. Verify migration 014 DDL against both measured SQLite versions and exercise it through the production `apply_migrations` runner, including failure rollback and two-connection CAS races.

No Migration 014 SQL has been authored or applied. This section records candidate shape only; V0.2 production preparation remains disabled until live evidence loaders, trust-root history checks, and commit-time revalidation exist.


### 13.6 Confirmed Linux and Windows runtime versions

The corrected workflow commit `4069da23b88a188b36c6257d9db0f839808415e0` completed Actions run `50627758974` with all five jobs successful. Its two full-test job logs record:

| Runner | Python | SQLite |
|---|---|---|
| `ubuntu-latest` (`test`) | 3.12.16 | 3.46.1 |
| `windows-2025` (`windows-native`) | 3.12.10 | 3.49.1 |

These are the actual CI runtime versions observed for this run. They establish compatibility targets for the project's current CI environments, not a universal minimum SQLite version. Migration 014 DDL and tests must pass on both versions. Do not use a feature introduced after SQLite 3.46.1 unless the supported runner matrix is deliberately changed and documented.


### 13.7 Proposed resolution of the remaining design decisions

Based on the existing immutable action snapshot and provenance schemas, the following choices are recommended for the Migration 014 implementation contract:

1. **Step proposal history:** do not add a separate proposal-history table in the first migration. Use CAS on the current `task_steps.proposal_revision`; each accepted V0.2 action snapshot already stores the complete canonical snapshot JSON and unique digest. Migration 014 should add UPDATE/DELETE rejection triggers for new and existing `action_snapshots` so the approved historical proposal/evidence remains durable. This preserves the exact reviewed snapshot, while explicitly not claiming to reconstruct every unreviewed intermediate proposal.
2. **Session lifecycle:** use exactly `active`, `closed`, and `expired`. Both terminal states are one-way; idle timeout is not inferred from `last_active_at` during reads. A Core-observed timeout must be committed as an explicit `active -> expired` transition with expected revision, event and audit. Legacy rows stay `legacy_unknown/0` and cannot satisfy V0.2 active-session checks.
3. **Permission expiry:** require explicit `expires_at` for all new V0.2 grants in the initial implementation. Do not create non-expiring exceptions until a specific permission class and policy rationale are separately reviewed. Legacy grants remain revision 0 and do not authorize V0.2 actions.
4. **Registry revision:** add an explicit `registry_revision`, starting at 0 for existing rows and 1 for new Core-created staged rows. Increment with CAS only when proposal/evidence identity or lifecycle/verification state changes; ordinary reads do not change it. Every mutation is atomic with its mandatory audit. Existing provenance and owner-review rows remain append-only evidence; no synthetic registry history is backfilled.
5. **Snapshot immutability:** Migration 014 should enforce no UPDATE/DELETE for `action_snapshots`. This is required before relying on snapshot JSON as durable evidence for a previously reviewed proposal. Existing rows are preserved byte-for-byte and become protected by the new triggers.
6. **Trust-root revisions:** existing roots remain revision 0. New roots start at 1. A revocation is a one-way CAS transition to revision 2 (or the next revision if the schema later admits other explicitly defined administrative states), and writes the matching unique revision event plus audit atomically. Since root identity is immutable, replacement remains a new key identity.

These are design resolutions for implementation review, not applied schema. Before writing SQL, confirm that all existing snapshot mutation paths are absent (or are migrated to insert-only), and test that the new immutability triggers do not conflict with any documented retention operation. V0.1 records remain unchanged; only future writes use the new revision contracts.


### 13.8 Action snapshot mutation-path verification

A complete SQL-reference scan of `jarvis_core/sqlite_store.py` found these action-snapshot operations:

- One INSERT path: `persist_action_snapshot` (around line 1305).
- Remaining references are SELECTs for snapshot retrieval, approval binding, and dispatch/approval revalidation.
- No UPDATE or DELETE statement for `action_snapshots` exists in the inspected repository implementation. The table is therefore already insert-only at the repository API layer, although the database does not yet enforce that property with triggers.
- Migration 014 can safely add database-level UPDATE/DELETE rejection triggers, subject to the test suite confirming no direct SQL maintenance/retention path relies on mutation. The current schema has no documented snapshot retention/deletion operation.
- The durable `snapshot_json` plus unique `snapshot_digest` is the historical record used by approval binding; it contains the complete canonical snapshot, not merely a pointer to the mutable current task-step row.

This closes the specific production repository mutation-path question for snapshots; it does not claim that all external database clients or undocumented manual maintenance scripts have been audited.


## 14. Final pre-SQL contract corrections from repository implementation review

### 14.1 Preserve V0.1 permission behavior; add separate V0.2 evidence readers

A critical compatibility boundary was confirmed in `SQLiteTaskRepository`:

- `claim_next_outbox` currently reads `session_permission_grants` using `revoked_at IS NULL` as part of the existing V0.1 dispatch authorization path.
- `get_active_session_permissions` also exposes the existing V0.1 grant view.
- Both existing grant APIs currently create/revoke rows without revision or expiry fields.

Do **not** globally tighten these existing V0.1 readers to `grant_revision >= 1 AND expires_at > now`; that would silently invalidate legacy V0.1 grants and change the established V0.1 execution contract. Migration 014 must preserve V0.1 rows and readers byte-for-byte/semantically.

Instead:
- Keep existing V0.1 grant methods/readers operating under their existing contract until a separately versioned migration of V0.1 behavior is approved.
- Add distinct V0.2 evidence methods that require `grant_revision >= 1`, an explicit `expires_at > CoreClock.wall_time_utc`, and `revoked_at IS NULL`; bind the exact observation/revision into the V0.2 snapshot.
- V0.2 production preparation remains disabled until all V0.2 readers and commit-time rechecks use this new predicate consistently.
- Never use a V0.1 reader result as proof of V0.2 grant validity.

This supersedes any broad reading of Section 9/13 that would apply the V0.2 legacy-exclusion predicate to existing V0.1 dispatch.

### 14.2 Existing write APIs and required versioned replacements

| Existing API | Current behavior | V0.2-safe replacement requirement |
|---|---|---|
| `grant_session_permission` | Inserts grant with no revision/expiry | New explicit V0.2 grant API validates expiry and writes revision 1; existing method remains V0.1-compatible |
| `revoke_session_permission` | One-way revoked_at update + audit | New V0.2 revoke API uses expected revision CAS, increments revision, binds audit and revocation event atomically |
| `get_active_session_permissions` | Reads all non-revoked rows | Keep V0.1 semantics; add a separate V0.2 evidence query with revision/expiry/clock binding |
| `add_skill_trust_root` | Inserts root and `trust_root.added` event in one transaction | New roots write `root_revision=1`; event includes the same revision |
| `get_skill_trust_root` | Returns identity/status, no revision/history | Add revision-aware evidence reader and validate complete event chain/trust-root state |
| `ingest_verified_skill_artifact` | Re-reads root and re-verifies signature inside `BEGIN IMMEDIATE` | Bind root revision in pre-read and transaction re-read; reject revision change even if identity/status appears unchanged |
| `stage_skill_manifest` and verified-artifact staging branch | Two registry insertion/update paths | Both write explicit `registry_revision=1`; every subsequent identity/lifecycle/verification mutation uses CAS + audit |
| `persist_action_snapshot` | Insert-only repository API, audit in same transaction | Keep V0.1 snapshot bytes unchanged; add database no-update/no-delete protection after compatibility tests |

### 14.3 Concrete additive DDL constraints

The eventual Migration 014 SQL should follow these rules:

- `sessions.lifecycle_state`: `TEXT NOT NULL DEFAULT 'legacy_unknown'` with CHECK in `legacy_unknown, active, closed, expired`; `lifecycle_revision INTEGER NOT NULL DEFAULT 0 CHECK (>=0)`. SQLite ALTER TABLE defaults intentionally classify all existing rows as legacy. New session inserts explicitly set active/revision 1.
- Add `session_lifecycle_events` with event ID, session ID, resulting revision, from/to states, actor, observed-at and canonical evidence JSON; unique `(session_id, lifecycle_revision)`; append-only triggers. A transition CAS, event, and audit must be one transaction.
- `task_steps.proposal_revision INTEGER NOT NULL DEFAULT 0 CHECK (>=0)`. New Core-created proposals start at 1. Replacement API is CAS and only permits changes before execution. Ordinary status, attempt, result and recovery updates do not change proposal revision.
- `session_permission_grants.grant_revision INTEGER NOT NULL DEFAULT 0 CHECK (>=0)`, `expires_at TEXT` (nullable only to preserve old rows). New V0.2 grants require explicit non-empty timezone-aware expiry and revision 1. Revoke increments revision by one with expected-revision CAS; legacy rows remain 0.
- `skill_trust_roots.root_revision INTEGER NOT NULL DEFAULT 0 CHECK (>=0)`. New enrollments set 1; existing roots remain 0. Extend `skill_trust_root_events` with `root_revision INTEGER NOT NULL`; unique `(key_id, root_revision)`. New enrollment event revision 1; revoke event uses old revision + 1. Keep migration 007's one-way revocation trigger.
- `skill_registry.registry_revision INTEGER NOT NULL DEFAULT 0 CHECK (>=0)`. Existing rows stay 0; new Core staging rows start at 1. Every state/evidence binding update uses explicit expected revision, increments once, and writes mandatory audit in the same transaction.
- Add indexes only where query plans justify them: `(session_id, revoked_at, grant_revision, expires_at)`; `(key_id, root_revision)`; `(session_id, lifecycle_revision)`. Do not add redundant duplicate unique indexes if a unique constraint already creates one.
- Catalogue and policy revisions use separate append-only tables; canonical bytes and digest are stored together. Inserts must be audited by Core APIs.

### 14.4 Migration 014 test gates (must run through production runner)

1. Apply migrations 001–013 and seed representative legacy rows in sessions, steps, grants, trust roots and registry; capture exact row values and V0.1 snapshot bytes.
2. Apply 014 through `apply_migrations`; assert all legacy rows retain their original business fields and get only revision 0 / `legacy_unknown` defaults; assert no expiry or provenance history is invented.
3. Insert new Core-style rows and assert revision 1, explicit lifecycle and explicit expiry.
4. Assert invalid states, negative revisions, missing new-grant expiry, duplicate event revisions and malformed canonical JSON are rejected.
5. Assert lifecycle, trust-root, grant and proposal CAS reject stale expected revisions; a losing concurrent connection observes zero changed rows or a defined busy/retry result and cannot duplicate event/audit.
6. Assert event + audit + state mutation are atomic: force audit failure and verify state/event rollback.
7. Assert snapshot UPDATE/DELETE fail at database level; verify approval/dispatch SELECT paths still work and snapshot bytes/digests remain identical.
8. Assert V0.1 grant readers/dispatch continue to return the same result for legacy non-revoked grants; V0.2 evidence readers reject revision-zero grants and expired grants.
9. Force a later statement failure in migration 014 and verify all 014 DDL and migration metadata roll back, while migrations 001–013 remain committed.
10. Run all tests on measured SQLite 3.46.1 (Linux) and 3.49.1 (Windows).

### 14.5 Remaining blockers before writing SQL

- Complete the V0.1 vs V0.2 grant-reader callsite map outside `sqlite_store.py`; do not globally alter V0.1 semantics.
- Inspect both skill-registry write paths in full and enumerate every registry state mutation before deciding exact revision increments.
- Define the exact lifecycle transition matrix (active->closed/expired only; whether close reason is mandatory) and audit action names.
- Confirm schema migration 014 table/column naming against all design docs and test fixture assumptions.
- Only then author SQL and tests together. No SQL has been created or applied in this checkpoint.


## 15. Compatibility refinements after test-fixture inspection

### 15.1 Do not add columns directly to sessions

The existing test suite and V0.1 fixtures use positional INSERT INTO sessions VALUES(?,?,?,?,?). Adding lifecycle columns directly to sessions would change the table's positional shape and break existing V0.1 callers/fixtures. To preserve the original table contract, use a side table instead:

- session_lifecycle: session_id primary key/FK, lifecycle_state constrained to legacy_unknown|active|closed|expired, lifecycle_revision >= 0, and nullable observed_at.
- Backfill every existing session with legacy_unknown/0 and observed_at=NULL; do not synthesize lifecycle timestamps.
- An AFTER INSERT ON sessions trigger creates a legacy_unknown/0 row for sessions inserted through existing V0.1 paths after migration. This preserves the existing five-column sessions table and positional INSERT compatibility.
- A new V0.2 Core session-creation transaction inserts the ordinary session row, then CAS-transitions its lifecycle side-table row from legacy_unknown/0 to active/1, and appends the corresponding lifecycle event and audit in the same transaction. No caller may infer active from the session row alone.
- Lifecycle state and revision are read from the side table. Missing lifecycle evidence is fail-closed as legacy/unknown, never active.

This supersedes the direct ALTER TABLE sessions ADD COLUMN lifecycle_state/lifecycle_revision candidate in Sections 13.2 and 14.3.

### 15.2 Preserve trust-root event history without fabricated revision numbers

Existing trust roots may already have both trust_root.added and trust_root.revoked events. Adding root_revision NOT NULL DEFAULT 0 plus a unique (key_id, root_revision) constraint would collide for old event pairs and would falsely assign a revision to historical events.

Use instead:
- Add nullable root_revision INTEGER to skill_trust_root_events, constrained to NULL or a positive integer.
- Leave every existing event at NULL; do not backfill synthetic revision numbers.
- Add a partial unique index on (key_id, root_revision) WHERE root_revision IS NOT NULL.
- New root enrollment writes root revision 1 and its trust_root.added event at revision 1.
- New revocation writes root revision old+1 and its trust_root.revoked event at that exact revision, in one transaction with audit.
- A V0.2 trust-root evidence reader requires a complete revisioned event chain for the current root and rejects revision-zero roots or historical NULL-revision event streams as V0.2 trust evidence. V0.1 trust-root verification remains unchanged.

### 15.3 Existing test fixture implications

Inspection of tests/test_sqlite_store.py found:
- Positional five-value inserts into sessions; the lifecycle side table avoids breaking them.
- Existing trust-root tests insert events using explicit column lists and assert append-only behavior; nullable revision preserves these fixtures.
- The registry manifest-drift test deliberately mutates skill_registry.manifest_json directly to prove dispatch rejects digest drift. Do not add a blanket registry UPDATE trigger in Migration 014. Instead, enforce revision CAS in Core write APIs and keep digest/binding validation at read/commit time.
- Existing dispatch tests revoke a grant directly to simulate a race; retain V0.1 schema/read behavior and ensure V0.2 evidence APIs are separate.
- Existing action-snapshot tests only insert/read snapshots and verify audit rollback; no direct UPDATE/DELETE maintenance path was found in this test file.

### 15.4 Corrected schema candidate summary

The side-table approach is now the preferred contract:
- Keep sessions unchanged; add session_lifecycle plus session_lifecycle_events.
- Add proposal_revision to task_steps.
- Add grant_revision and nullable legacy-compatible expires_at to session_permission_grants.
- Add root_revision to skill_trust_roots; add nullable root_revision to existing trust-root events and a partial unique index.
- Add registry_revision to skill_registry.
- Add immutable action-snapshot triggers after verifying no tests or maintenance paths require mutation.
- Preserve all V0.1 readers, writers, positional session inserts, and legacy event rows. New V0.2 evidence methods are separate and fail closed on revision 0/unknown evidence.

No SQL has been authored or applied. This refinement prevents a migration designed for V0.2 evidence from silently breaking the existing V0.1 table/API contract.


## 16. Repository callsite map update (2026-12-20)

### 16.1 Registry mutation paths found in SQLiteTaskRepository

A full read of both registry writers confirms the current production write surface inside sqlite_store.py:

1. stage_skill_manifest: INSERT staged/pending_review registry row. Under Migration 014, the new row must explicitly start at registry_revision=1.
2. ingest_verified_skill_artifact, staged branch: may INSERT a new staged registry row (revision 1), or bind provenance to an existing unbound staged row with one UPDATE (revision CAS + increment). The current UPDATE sets verification_status, artifact_digest, provenance_id and updated_at; the future versioned path must additionally predicate on expected registry_revision and set registry_revision=expected+1.
3. _record_skill_owner_review: reads registry/provenance binding and appends an immutable review row; it does not update skill_registry lifecycle state.
4. No other skill_registry INSERT/UPDATE/DELETE was found in the inspected sqlite_store.py implementation. Existing tests intentionally perform direct UPDATE for manifest-drift/tamper simulation; do not add a blanket database UPDATE prohibition to skill_registry.

This is a repository-file scope finding, not a claim that every external script or uninspected test utility has been exhaustively searched.

### 16.2 Trust-root revision race boundary

ingest_verified_skill_artifact currently reads a trust root before bounded ZIP inspection, then re-reads it under BEGIN IMMEDIATE and re-verifies the signature. The current comparison checks key_id identity but has no revision field. With Migration 014, the V0.2 path must capture root_revision in the first read and require exact equality in the transactional re-read, as well as require a complete revisioned event chain and currently trusted status. A change/revoke/re-enroll race must fail closed even if the key identity is unchanged. Keep the V0.1 path behavior separate until its versioned replacement is ready.

### 16.3 Other inspected repository consumers

- action_source._resolve_echo_action_source_in_snapshot reads task/session/step proposal fields inside an existing read transaction. It is explicitly a fixture echo resolver; it must remain fixture-only. A future V0.2 production resolver must read lifecycle side-table state and proposal_revision in the same consistent read snapshot.
- approval_inbox is a read-only projection over approvals/action_snapshots and verifies snapshot binding. It has no snapshot write path.
- dispatcher, recovery_coordinator, receipt_bridge, task_coordinator and task_scheduler inspected here do not contain direct SQL references to the session grant, trust-root, registry or action-snapshot tables; their persistence calls route through SQLiteTaskRepository.
- The two V0.1 grant readers remain claim_next_outbox and get_active_session_permissions in sqlite_store.py. The V0.2 grant evidence reader must be a distinct API; do not change either V0.1 query as part of this migration.

### 16.4 Implementation order after this audit

1. Write migration DDL and migration-level schema tests together, but do not yet wire V0.2 preparation.
2. Run the complete 001–014 chain via the production apply_migrations runner on both CI platforms.
3. Verify legacy fixtures, including positional sessions inserts, still pass.
4. Implement new versioned Core repository APIs with separate V0.2 evidence reads and CAS writes.
5. Add transaction rollback and two-connection race tests.
6. Keep production V0.2 action preparation disabled until the live source/session/catalogue/grant/policy/trust-root loaders and final commit-time rechecks are implemented.

No Migration 014 SQL or production runtime APIs have been added in this audit checkpoint.


## 17. Migration 014 implementation checkpoint (2026-12-20)

Migration 014 has now been authored in both canonical source and packaged runtime locations:

- `database/014_v02_evidence_foundations.sql`
- `jarvis_core/migrations/014_v02_evidence_foundations.sql`

The two files are byte-identical. The migration is additive and preserves the V0.1 session table's five-column positional contract and existing V0.1 grant query/write semantics.

### 17.1 Implemented schema safeguards

- `session_lifecycle` side table; pre-existing sessions are backfilled as `legacy_unknown/0` with no invented observation time.
- An AFTER INSERT trigger creates the same legacy/unknown state for sessions created by old V0.1 insert paths.
- Lifecycle transitions are constrained to `legacy_unknown -> active -> closed|expired`, exactly one revision increment per transition; reactivation and revision skips are rejected. Lifecycle event inserts must match the current state/revision/time; event rows are append-only.
- `task_steps.proposal_revision`, `session_permission_grants.grant_revision`, `skill_trust_roots.root_revision`, and `skill_registry.registry_revision` are added with legacy default 0.
- `session_permission_grants.expires_at` is nullable solely for legacy compatibility; V0.2 grant creation/read APIs are not yet implemented.
- Existing trust-root events retain NULL `root_revision`; new revision values must be positive and unique per key via a partial unique index.
- Action snapshots now reject UPDATE and DELETE at the database boundary.
- Added evidence lookup indexes for grants and registry revisions.

### 17.2 Migration-level tests added

The SQLite repository suite now exercises:
- legacy five-column session inserts and side-table backfill/trigger behavior;
- revision-zero defaults and unchanged V0.1 permission projection;
- snapshot UPDATE/DELETE rejection;
- lifecycle event uniqueness, append-only behavior, one-way transitions and revision increments;
- migration 014 failure rollback, including DDL and schema_migrations metadata rollback;
- contiguous migration numbering and idempotent application.

### 17.3 CI verification

GitHub Actions run `50628888758` completed all five jobs successfully:
- `test`: success
- `windows-native`: success
- `package-wheel`: success
- `windows-package-smoke`: success
- `msix-manifest`: success

This run validates the complete 001–014 migration chain on the configured Linux and Windows CI environments, and confirms the migration is included byte-for-byte in the built wheel.

### 17.4 Explicit implementation boundary

Migration 014 only establishes schema and database constraints. It does **not** yet implement V0.2 repository APIs for session creation/transition, step proposal CAS, expiring grant creation/revocation/read, trust-root revision enrollment/revocation, registry revision updates, catalogue or policy persistence, nor production live-evidence preparation. Existing V0.1 grant methods/readers remain unchanged. V0.2 production action preparation remains disabled until those APIs, audit transactions, race checks and live evidence loaders are implemented and tested.


## 17. First V0.2 versioned repository APIs

Migration 014 is present as an additive schema migration. The first repository APIs are now implemented without changing V0.1 entry points:

### 17.1 Session, step proposal and permission evidence

- create_session_v02 creates a session and atomically activates lifecycle revision 1 with event and audit.
- get_session_lifecycle_evidence_v02 requires a matching revision/event/audit record.
- transition_session_lifecycle_v02 uses expected-revision CAS and one-way active-to-terminal transitions.
- replace_step_proposal_v02 uses proposal-revision CAS and appends a proposal event plus audit; ordinary workflow status/attempt/result changes do not advance proposal revision.
- grant_session_permission_v02 requires explicit expiry and an active V0.2 session; new grants start at revision 1.
- revoke_session_permission_v02 increments the grant revision with CAS and writes audit atomically.
- get_active_session_permissions_v02 excludes legacy revision-zero, revoked and expired grants. Existing V0.1 methods/readers remain unchanged.

### 17.2 Trust-root evidence API (new in this checkpoint)

- add_skill_trust_root_v02 enrolls only revision 1, with matching revisioned trust_root.added event and Core audit in one transaction.
- get_skill_trust_root_evidence_v02 requires a contiguous revision 1 or 1→2 event chain, matching audit rows, exact enrollment identity binding, valid Ed25519 key/fingerprint, and state/revocation actor/time consistency. Legacy revision-zero roots fail closed.
- revoke_skill_trust_root_v02 only accepts expected revision 1 and atomically advances to revision 2, appending the matching event and audit. Repeat/stale revocation is rejected.
- These methods do not enroll publisher keys automatically, grant publisher trust, verify user ownership, or invoke artifact/network acquisition. They are persistence/evidence boundaries only; caller-side trusted owner confirmation and provenance signature verification remain required.

### 17.3 Registry evidence API (new in this checkpoint)

- stage_skill_manifest_v02 creates a staged/pending-review registry record at revision 1, with canonical manifest digest and a revision-bound Core audit.
- get_skill_registry_evidence_v02 only returns a revision-1 staged record when the manifest JSON is canonical, digest matches, schema validates and the matching audit exists.
- Legacy revision-zero records and unsupported future revisions fail closed.
- No V0.2 provenance-binding, verification-state transition, owner approval or enablement API has been added. The new stage API cannot enable a skill. Existing V0.1 staging/ingestion paths remain unchanged.

### 17.4 Tests and CI checkpoint

- Added tests for trust-root revisioned enrollment/revocation, legacy fail-closed, audit rollback, and registry revision-1 staging/readback, legacy rejection and audit rollback.
- An initial CI run exposed two test-fixture defects (binary fingerprint was passed through a JSON digest helper; a two-connection race fixture closed before committing parent rows). Both fixtures were corrected; do not treat the failed run as a code regression.
- Corrected trust-root API/hardening CI run 50631893824 completed all five jobs successfully.
- Registry API test run 50632006590 was queued/in progress at the time of this update; its final status must be checked before calling this checkpoint green.

No V0.2 action preparation or dispatch path has been enabled. Real provider/network/model calls, workers, IPC and shell remain closed.
