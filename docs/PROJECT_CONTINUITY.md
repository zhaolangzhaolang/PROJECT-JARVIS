# PROJECT JARVIS — Continuity Record

Last verified against the default branch: 2026-12-20 (Asia/Kuala_Lumpur).

This file is the durable hand-off record for continuing development across ChatGPT conversations. The Git repository and its committed source/docs/CI evidence are authoritative; chat history is not.

## Product direction

Build a personal AI system with a Core-owned control plane:
- JARVIS Core owns task state, memory boundaries, provider routing, policy, permissions, approvals, capabilities, dispatch, verification, audit, and recovery.
- Models and external tools are replaceable, untrusted capability providers. They may propose; Core validates and decides.
- Prefer tool orchestration, on-demand activation, replaceable adapters, and gradual migration from existing tools.
- Local/cloud hybrid is acceptable, but private/local-only data must not silently egress to cloud.

## Non-negotiable constraints

- Do not install software, change settings, or run code on the user's Windows host without separate explicit authorization.
- Do not expose secrets, credentials, private prompts, or authority-bearing Core internals to models/adapters.
- Model output, tool output, retrieved content, and persisted task input are untrusted proposals.
- No model/tool/UI/CLI may self-authorize, bypass policy, mint capabilities, approve actions, or directly access the Core database.
- Approval decisions stay fail-closed until a review-digest-bound one-time challenge and an independently trusted display/user-presence design are implemented and explicitly reviewed.
- Do not enable real workers, processes, IPC, arbitrary shell, real tool execution, external network acquisition, provider SDK/HTTP, OAuth, or real model API egress without a separate design and explicit user authorization.
- Never claim tests passed unless the corresponding GitHub Actions jobs are completed successfully. Distinguish code committed, CI pending, CI failed, and CI passed.
- Public repository status was explicitly approved by the user. Do not ask again or recommend paid billing/payment setup as a prerequisite for ordinary public-repository Actions.

## Development workflow

The user has approved autonomous continuous progress for safe, bounded development:
1. Inspect the current default-branch source, project docs, and latest relevant Actions evidence before resuming.
2. Continue through safe implementation, tests, docs, and CI checks without asking after every small step.
3. Keep changes incremental; inspect failed CI logs and fix failures before marking a stage complete.
4. Update `docs/CURRENT_STATUS.md`, `docs/NEXT_STEPS.md`, and this continuity record when meaningful milestones change.
5. Pause only for a genuinely required user decision or separate authorization (especially external services, cost, host changes, privilege escalation, real execution, or network/model egress).

Autonomous progress is not background execution: ChatGPT cannot keep working or send messages after a conversation turn ends. On a new turn/window, read this file and the two status/next-step files, then resume from the latest committed state.

## Current verified milestone (2026-12-20)

### Fixture-only action provenance and review

- Core action-source provenance design: `docs/CORE_ACTION_SOURCE_PROVENANCE_DESIGN_V0.1.md`.
- Fixture-only read-only resolver accepts task_id/step_id, reads task/step/session consistently, and treats `task_steps.input_json` as untrusted proposal data.
- Strict parsing/validation rejects malformed or authority-shaped input, duplicate JSON keys, non-finite numbers, invalid message content, and forged operation/target fields.
- Runtime facade is READY-gated and uses Runtime-owned CoreClock time; caller-supplied CanonicalActionInput/time is not accepted.
- Fixture safe preview is Core-derived and preview-only; it does not create approval, capability, Outbox work, dispatch, or execution.
- Source-bound approval review checks task/step/session proposal, approval row, persisted snapshot, and safe preview within one SQLite read transaction.
- Legacy caller-supplied CanonicalActionInput review facade fails closed.
- Approval decision API remains fail-closed.

### Latest CI evidence checked

The following runs were inspected through their five job summaries; all five jobs in each run completed successfully:
- `50620843586`
- `50620871596`
- `50620878648`
- `50622988599` — latest source-bound approval review milestone.

The five jobs are Linux tests, Windows native tests, package wheel, MSIX manifest, and Windows package smoke. The latest relevant run is `50622988599`. Treat this as the latest verified milestone only; re-check Actions when resuming because newer commits/runs may exist.

## Next development focus

1. Review the existing `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md` and `docs/APPROVAL_AUTHENTICATOR_THREAT_MODEL_V0.1.md`.
2. Produce a bounded protocol/state-machine review covering challenge issuance, exact review digest binding, intended decision, owner/key identity, nonce, short expiry, one-time consumption, revocation, replay, concurrency, crash recovery, audit atomicity, and trusted display/user presence.
3. Compare candidate authenticator/display models without assuming the user owns a second device or has selected Windows Hello/FIDO2.
4. Keep the work design/review-only until the concrete trusted display and authenticator are selected. Do not add a migration or decision API merely to make progress.
5. After that review, continue the highest-value safe Core work that does not cross the approval/execution boundary; record blockers explicitly.

## Resume checklist for a new conversation

- Read `docs/PROJECT_CONTINUITY.md`.
- Read the latest relevant sections of `docs/CURRENT_STATUS.md` and `docs/NEXT_STEPS.md`.
- Inspect the latest commits/default branch and recent GitHub Actions runs; verify exact job conclusions rather than relying on old chat summaries.
- Check whether the listed next step is still current; update this file if the repository has advanced.
- Continue autonomously within the constraints above.


## Latest design review update (2026-12-20)

- Added `docs/APPROVAL_DECISION_CHALLENGE_PROTOCOL_REVIEW_V0.1.md` (commit `723872c19bcd183dcc43624c67aad354f0cc3cb0`).
- Review conclusion: the challenge design has sound binding/transaction principles but is not implementation-ready. The independent trusted-display authenticator and production review schema remain unresolved.
- The protocol review specifies challenge states, exact binding, issue/redeem transaction shape, and adversarial cases including display substitution, replay, revocation, concurrency, crash ambiguity, and audit rollback.
- No schema/API/authenticator/UI/IPC/decision mutation was added. Approval decision remains fail-closed.
- Documentation CI for continuity/status commits `814740f`, `50fb6c0`, and `d36ae64` was in progress at the time of this update. The protocol-review commit had no push run visible yet; check CI before claiming docs verified.
- Next safe task: define a device-neutral authenticated transaction-display payload and authenticator evaluation checklist; do not select a device or implement until an acceptable trusted-display path is confirmed.


## Trusted transaction display contract (2026-12-20)

- Added `docs/TRUSTED_TRANSACTION_DISPLAY_CONTRACT_V0.1.md` (commit `2caecf67f3e6f58aded788ab7fb5a175a8a140e2`).
- Defines a device-neutral authenticated display payload, minimum review fields, user interaction rules, response binding, failure behavior, and a candidate-device evaluation checklist.
- No device or authenticator is selected or assumed available. User confirmation of a concrete candidate and evidence against the checklist remain required before implementation.


## Production action preparation boundary review (2026-12-20)

- Reviewed the current fixture resolver, source-bound review, Action Snapshot, Policy, registry/provenance schema, owner skill-review schema, and session/grant schema.
- Added `docs/PRODUCTION_ACTION_PREPARATION_DESIGN_V0.1.md` (commit `14000271fb0d05fdd692521a755f5936747bcca2`).
- Key finding: the fixture resolver is correctly narrow; production generalization is blocked by missing explicit session lifecycle, a production operation catalogue/input-schema contract, and end-to-end snapshot bindings for artifact/provenance/owner review/trust-root/grant/policy revisions.
- Existing `sessions` schema has no active/revoked lifecycle. `last_active_at` is not authorization and must not be treated as an expiry or active lease.
- No production resolver, migration, approval decision, capability, Outbox, worker, IPC, shell, network or execution was added.
- Documentation CI for prior continuity/status/display commits `2e7d7bc`, `2acae9b`, `98a410f` completed successfully (runs `50623657687`, `50623643718`, `50623650812`, five jobs each). The production-design commit had no push run visible at the first check; re-check before claiming CI.


## Core Session Lifecycle V0.1 design (2026-12-20)

- Added `docs/CORE_SESSION_LIFECYCLE_DESIGN_V0.1.md` (commit `7fc5848e6622999e7c57478750e32781112e15c9`).
- Defines monotonic active → closed/revoked lifecycle, atomic grant revocation, expected-version concurrency, same-transaction session checks, and outstanding approval/challenge invalidation.
- No automatic expiry is inferred from `last_active_at`; V0.1 expiry semantics remain an explicit product gate.
- No migration or code has been added. Production action preparation remains design-only.


## Core Operation Catalogue V0.1 design (2026-12-20)

- Added `docs/CORE_OPERATION_CATALOGUE_DESIGN_V0.1.md` (commit `604b4176c4fbcdeac4e2ec3c45cbee4501b5b6ff`).
- Defines Core-owned immutable operation entries, strict input schemas, typed target resolvers, manifest/catalogue agreement, Core-authored review labels, and revision invalidation.
- Production Action Preparation design is recorded in `docs/PRODUCTION_ACTION_PREPARATION_DESIGN_V0.1.md`.
- Session lifecycle design is recorded in `docs/CORE_SESSION_LIFECYCLE_DESIGN_V0.1.md`.
- Actions run `50624017870` verified the production preparation design with all five jobs successful. The session lifecycle and follow-up documentation commits were queued/in progress at last check; verify before claiming green.


## CI follow-up (2026-12-20)
- Production action preparation design commit `14000271`: run `50624017870`, all five jobs successful.
- Session lifecycle design commit `7fc5848e`: run `50624093572`, all five jobs successful.
- Core Operation Catalogue commit `604b4176`: run `50624165853`, still in progress at last check.
- Continuity/status updates and the latest catalogue-related doc updates have runs `50624179836`, `50624187198`, and `50624195398`; these were not all complete at last check. Recheck before claiming green.


## 2026-12-20 continuation — Action Snapshot V0.2 evidence binding

- Added `docs/ACTION_SNAPSHOT_V0.2_EVIDENCE_BINDING_DESIGN.md` (commit `0f716818ea28d3a05eecbad8d7d23b44eef21fb8`). It defines typed source/session/catalogue/manifest-provenance/trust-root/owner-review/grant/policy/CoreClock evidence, canonical serialization, V0.1 legacy preservation, coordinated verifier/approval/inbox/review/challenge/dispatch updates, freshness invalidation, and transaction/race requirements.
- This is design-only. No migration, code, production resolver, approval decision, capability, Outbox, worker, IPC, shell, network, provider egress or execution was enabled.
- The four previously pending documentation CI runs are now verified: #50624165853, #50624179836, #50624187198 and #50624195398 each completed all five jobs successfully.
- Next: inspect the actual migration sequence and every snapshot/approval/inbox/review consumer; finalize canonical evidence serialization and test vectors before implementing V0.2 types/verifier. Do not assume Migration 014 is free until checked.


## 2026-12-20 — Snapshot consumer inventory

- Inspected migration directory: current sequence is 001–013; 014 is the next available migration number at this inspection point (must recheck before implementation).
- Inspected `database/004_action_snapshots.sql`, `jarvis_core/action_snapshot.py`, `sqlite_store.py`, `approval_inbox.py`, `approval_review.py`, `action_source.py`, dispatcher and directly related test files.
- Added section 13 to `docs/ACTION_SNAPSHOT_V0.2_EVIDENCE_BINDING_DESIGN.md` (commit `3536009f3b5381ae4ece9fb26d33f1b77b55db64`) identifying the exact consumers. Important: Approval Inbox currently labels V0.1 checksum/binding integrity as `verified`; V0.2 must separate integrity/profile/evidence states so this is not mistaken for production provenance verification.
- The `consume_approval_and_prepare_invocation` repository method is a security-sensitive approval-consumption/invocation/outbox/capability boundary and must be included in coordinated V0.2 gating. No execution path was enabled.


## 2026-12-20 — V0.2 canonicalization foundation

- Implemented `jarvis_core/action_snapshot_v02_canonical.py` (commit `bf500f0e4de477e784e3d685c07966f2fd81e37a`) and adversarial tests `tests/test_action_snapshot_v02_canonical.py` (commit `0336f825051bd20c1802b4ce9e54784969973f47`).
- The pure helper provides V0.2 domain-separated SHA-256, deterministic UTF-8 JSON, NFC enforcement, duplicate-key rejection, non-finite/floating-point rejection, bounded depth/size/items, and exact canonical-byte parsing. It grants no authority and performs no persistence or execution.
- This is only the canonical serialization foundation, not the complete V0.2 typed evidence schema/verifier. CI for these commits is pending verification.


## 2026-12-20 — V0.2 typed evidence schema implementation

- Verified GitHub Actions run `50624765197`: all five jobs completed successfully for the canonical serializer and its adversarial tests.
- Added `jarvis_core/action_snapshot_v02.py` and `tests/test_action_snapshot_v02_schema.py`. The validator enforces exact envelope/section keys, bounded identifiers, positive revisions, lowercase SHA-256 syntax, UTC timestamps, sorted unique grant IDs, active session/healthy clock, and cross-section source/session/catalogue/provenance/policy consistency.
- The returned immutable typed envelope and digest establish structural validity/integrity only. They do not authenticate evidence, verify signatures or trust roots, establish live freshness, or grant authority.
- No migration, production resolver, approval decision, capability, Outbox, worker, IPC, shell, network, provider egress, or execution path was added.
- Schema commit `abf5a0d` requires its own Actions verification; do not infer its status from the earlier canonical-only run.


## V0.2 typed evidence validator hardening

- The initial typed-schema commit's Actions run 50624973391 completed all five jobs successfully.
- Follow-up hardening recursively freezes the returned payload/evidence and recomputes the grant-set digest from canonical active grant records; mismatch is rejected and covered by a test.
- Follow-up commits e511004, f34aeee, e518dbc, and be59ca4 require their own Actions verification; latest observed run 50625066457 was queued at the time of this record.
- This remains structural validation/integrity only, not signature verification, live database freshness, authorization, or execution.


## V0.2 section digests and pure byte verifier

- Verified Actions run 50625152672: all five jobs completed successfully for the preceding typed schema/deep-freeze/grant-digest baseline.
- Added an exact evidence.section_digests map and recomputation of each source/session/catalogue/provenance/grants/policy/clock digest using a section-name domain-separated canonical payload.
- Added verify_action_snapshot_v02_bytes(raw), which parses canonical bytes and then validates the typed envelope, grant-set digest, section digests and cross-field constraints.
- Added tamper and section-map shape tests. These newest commits still require their own Actions run; no success is claimed yet.
- The verifier establishes canonical structural integrity only. It does not authenticate signatures/publishers/trust roots, query live database state, or grant approval/execution authority.


## V0.2 request identity binding

- Added request_id to the canonical action section and require exact equality with source evidence request_id, task_id and step_id. Added a request-identity substitution test.
- Actions run 50625707177 completed all five jobs successfully for the per-section digest and byte-verifier baseline. The later request_id-binding commits have not yet received a separately confirmed run.
- The design document status now accurately distinguishes implemented pure verification layers from still-unimplemented persistence, live evidence authentication and authority boundaries.


## V0.2 preparation-time temporal consistency

- Active grant validity is checked at action.created_at: granted_at cannot be later than preparation, and expires_at (when present) must be strictly later. Tests reject future-issued and expired grants.
- action.created_at must equal the CoreClock wall_time_utc observation; a mismatch is rejected and tested.
- Run 50625893142 was partially complete at last inspection: test and msix-manifest passed; windows-native, package-wheel and windows-package-smoke remained in progress. The newest CoreClock timestamp commit requires a subsequent CI run; do not claim it passed yet.


## Approval Inbox V0.1 integrity wording correction

- The inbox previously emitted the ambiguous status `verified` after V0.1 checksum/binding checks. It now emits `v01_integrity_verified` and warning `v01_integrity_only_not_provenance_verified`, making clear this is not production provenance/publisher authentication.
- Tests were updated to assert the explicit profile and warning. The inbox change's own Actions run is not yet confirmed.
- Actions run `50625933822` passed all five jobs for grant time-window and CoreClock/action timestamp consistency. Documentation run `50625957114` also passed all five jobs.


## V0.2 live evidence availability audit

- Added docs/ACTION_SNAPSHOT_V02_LIVE_EVIDENCE_AVAILABILITY.md after read-only inspection of migrations 001–013 and current Core source.
- Current schema gaps: sessions lack lifecycle status/version; task_steps lack step_version; session grants lack revision/expiry; no persisted production operation catalogue or policy config revision; CoreClock is process-local; trust roots have no explicit revision. Provenance and owner-review records exist but still require real signature, trust-root and digest-link verification.
- A production live-evidence loader or production V0.2 preparation cannot honestly be implemented until these models and revision semantics exist. Do not substitute updated_at, row existence or digest syntax for missing evidence.
- Audit only; no Migration 014, production resolver, approval/dispatch changes or execution authority added.


## Migration 014 evidence foundations design

- Added docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md. It specifies legacy_unknown/0 for existing session lifecycle, step proposal revision, grant revision and trust-root revision; new Core-created records start at explicit version 1. It also designs immutable Core operation-catalogue and policy-revision records.
- Migration 014 SQL is not created or applied. The design requires repository API/call-site updates, rollback/concurrency tests and preservation of all V0.1 rows before any production resolver.
- Actions run 50626129516 completed all five jobs successfully, including the Approval Inbox V0.1 integrity-only wording correction. The design-doc commit triggered run 50626244490, whose result is pending.



## 2026-12-20 — Migration 014 repository write-callsite audit
- Migration 014 remains design-only; no SQL migration has been created or applied.
- GitHub Actions run `50626244490` completed successfully: `test`, `windows-native`, `msix-manifest`, `package-wheel`, and `windows-package-smoke` all succeeded.
- Static source audit identified the production write surface: session rows and task-step proposals currently have no Core repository creation API; task-step writes found in Core are dispatch/recovery status transitions only. Session/task-step INSERTs are currently test fixtures.
- Grants have audited create/revoke APIs, but active-grant readers and dispatch revalidation currently filter revocation only; expiry/revision must be wired consistently.
- Trust-root enrollment is implemented with an append-only added event; no Core-owned trust-root revocation method was found in the audited source. Registry staging has two insertion paths; provenance and owner reviews are append-only.
- Updated `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md` with the detailed inventory and explicit audit boundary. Next gate: review repository public methods and callers, design missing session/task-step creation and trust-root revocation APIs, then finalize migration semantics before authoring SQL.


## 2026-12-20 — Core evidence repository API contracts
- Confirmed Actions run `50626609951` completed successfully across all five jobs.
- Expanded `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md` with proposed Core-only APIs for session creation/lifecycle, atomic request/task/step proposal creation and revisioned replacement, trust-root revocation, and grant expiry/revision semantics.
- Explicitly preserved legacy rows as revision zero/unknown; new Core-created evidence starts at revision one. No synthetic legacy lifecycle, expiry, provenance, or revision facts are inferred.
- Defined CAS, atomic audit/event, rollback, race, read-path parity, V0.1 byte-preservation, and no-external-calls-in-transaction test gates.
- No Migration 014 SQL or runtime API implementation has been created. Next: map each proposed API to current callers and fixtures; produce the migration/test matrix before SQL authoring.


## 2026-12-20 — Migration 014 test matrix
- Added a six-area migration/test matrix to `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md`: sessions, request/task/step proposals, permission grants, publisher trust roots/events, immutable operation catalogue, and immutable policy revisions.
- Specified revision-zero legacy treatment, revision-one new Core records, exact read-path/CAS/rollback/concurrency requirements, SQLite compatibility checks, and staged schema/API rollout.
- No SQL or runtime APIs have been implemented. V0.2 production preparation remains disabled pending live evidence loading and final transactional rechecks.
- Latest CI run for the preceding API-contract design commit `50626910899`: test and MSIX jobs passed; package-wheel, Windows-native, and Windows package smoke were still running at last check. The migration-matrix commit and subsequent continuity updates have their own CI runs queued/pending.


## 2026-12-20 — Concrete Migration 014 repository method map
- Rechecked Actions runs #50626977446, #50626991771, #50626997677 and #50627002321; all five jobs in each run completed successfully.
- Added a concrete method/caller map to Section 11 of `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md`.
- Grant read sites in `sqlite_store.py` are precisely the Outbox claim-time permission revalidation query and `get_active_session_permissions`; both are revocation-only today. Other modules still need a repository-wide direct-table scan.
- Trust-root ingestion already performs an in-transaction re-read and signature re-verification, but no explicit root revision/event-history binding exists. Trust-root revocation is currently only simulated with direct SQL in tests; no Core-owned revoke method exists.
- Both registry insertion paths and immutable owner-review methods are mapped. Session and task/step proposal creation APIs remain absent; dispatch/recovery status writes must not change proposal revision.
- No migration SQL, runtime APIs, or execution authority were added. Next gate: repository-wide table-reference/caller scan and SQLite migration-runner compatibility review.

 
## Migration runner / SQLite compatibility review (2026-12-20)
- Added Section 12 to `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md`.
- Production migration runner applies each version separately under `BEGIN IMMEDIATE`, checks contiguous versions and SHA-256 checksums, executes complete statements individually, and rolls back failed DDL + migration metadata.
- This is atomic failure rollback, not downgrade support; earlier migrations remain committed if a later pending migration fails.
- Runtime requirements observed: Python >=3.12, SQLite JSON1, foreign keys; no declared SQLite minimum version. CI must record `sqlite3.sqlite_version` and test exact migration syntax on each supported runner.
- No Migration 014 SQL, API, or authority changes were made.

 
## SQLite runtime observability (2026-12-20)
- Rechecked Actions runs 50627375798, 50627395511 and 50627401297; all five jobs in each completed successfully.
- Reviewed all SQLiteTaskRepository public method declarations and the full SQLite repository test file. Direct SQL inserts/updates in tests are fixture, trigger, or negative-path setup; no new production proposal/session creation API exists.
- Added CI reporting of Python and SQLite runtime versions to both Linux and Windows full-test jobs. Commit dfa9ff52bdb57d17669ff1fe9f8a25d354c833ec is awaiting its own CI.
- GitHub code-search did not provide usable repository-wide results, so this pass does not claim exhaustive exclusion of direct SQL callers across every module. Keep this as an explicit audit limitation.
- Migration 014 remains design-only; no SQL or runtime schema changes.


## Migration 014 candidate schema checkpoint (2026-12-20)
- Verified successful CI runs 50627567684, 50627588057, 50627595341 (five jobs each).
- Actual Linux test runner reports Python 3.12.16 and SQLite 3.46.1. The first version-report change missed Windows-native; commit 4069da23b88a188b36c6257d9db0f839808415e0 corrects this. Awaiting new CI evidence for Windows.
- Added Section 13 to docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md: candidate revision/expiry columns, legacy-zero semantics, immutable catalogue/policy revision tables, indexes and CAS/atomicity requirements.
- Outstanding design decisions: proposal history vs current-row CAS, session lifecycle vocabulary/idle expiry, whether any permission can be non-expiring, and registry revision vs immutable registry events.
- No Migration 014 SQL, database changes or runtime APIs created. V0.2 production prep remains disabled.


## Confirmed runtime matrix and action snapshot review (2026-12-20)
- CI #50627758974 passed all five jobs. Runtime versions: Linux Python 3.12.16 / SQLite 3.46.1; Windows Python 3.12.10 / SQLite 3.49.1.
- Migration 014 design Sections 13.6–13.8 record runtime evidence, proposed resolution of remaining schema choices, and the action snapshot SQL mutation-path review.
- Action snapshots have one INSERT path in SQLiteTaskRepository and read-only consumers; no repository UPDATE/DELETE path was found. Candidate migration will add database immutability triggers after test/maintenance compatibility is checked.
- No Migration 014 SQL/runtime changes yet. V0.2 production preparation remains disabled.
- Last observed docs CI: #50627893186 and #50627923711 in progress; continuity updates #50627845605, #50627850597 and #50627854870 succeeded.


## Migration 014 compatibility audit checkpoint (2026-12-20)
- Added design Sections 14–16 covering exact V0.1/V0.2 boundaries, fixture compatibility, registry writers and V0.2 trust-root race requirements.
- sessions remains five columns; lifecycle evidence will be a side table. Existing and later V0.1 sessions get legacy_unknown/0, preserving positional INSERT compatibility.
- V0.1 permission methods and readers remain unchanged; new V0.2 evidence queries separately enforce revision and expiry. This avoids silently changing V0.1 dispatch semantics.
- Historical trust-root events retain NULL revision; new revisioned events use a partial unique index. No historical revision backfill.
- Registry writer inventory: stage insert and artifact-ingest insert/bind update. Owner review does not mutate registry. Preserve direct tamper test; no blanket registry update trigger.
- Snapshot path: one repository INSERT, read-only consumers; candidate DB immutability triggers remain subject to CI tests.
- Trust-root ingestion must compare exact revision across pre-inspection read and in-transaction re-read in V0.2.
- No SQL or production APIs added. V0.2 production preparation remains disabled.


## Migration 014 implementation checkpoint (2026-12-20)
- SQL authored in database/014_v02_evidence_foundations.sql and mirrored byte-for-byte under jarvis_core/migrations/.
- CI run 50628888758 completed all five jobs successfully, including full test suites on Linux/Windows, wheel migration-resource verification, Windows package smoke, and MSIX manifest validation.
- Session lifecycle side table preserves the original five-column sessions contract. Legacy sessions remain legacy_unknown/0; lifecycle transitions are one-way and revision-bound; lifecycle events are append-only and must match the current state.
- Added revision-zero legacy-compatible fields for task proposals, grants, trust roots and registry; nullable grant expiry only preserves legacy rows; old trust-root event revision remains NULL.
- Action snapshots are immutable at the database boundary.
- Migration tests cover V0.1 compatibility, snapshot immutability, lifecycle transition constraints, migration idempotency/contiguous numbering and full Migration 014 rollback.
- Important boundary: schema only. No V0.2 repository APIs, provider/model/network calls, or production action preparation enabled. V0.1 grant semantics unchanged.
- Next phase: implement V0.2 Core-owned repository APIs and evidence loaders with CAS, atomic audit, rollback and concurrency tests; keep production preparation disabled until all live evidence and final rechecks are complete.
