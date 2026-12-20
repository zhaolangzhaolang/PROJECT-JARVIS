# Core Session Lifecycle V0.1 Design

## Status

Design-only. No schema migration or lifecycle API is added. Existing sessions remain governed by the current schema until a separately reviewed migration is implemented.

## 1. Problem and current schema

Migration 001 currently stores:
- `session_id`
- source (`desktop_text`, `desktop_voice`, `mobile`, `api`)
- privacy_mode
- created_at
- last_active_at

There is no explicit lifecycle status, close/revoke timestamp, lifecycle version, or expiry. Therefore a row's existence and a recent `last_active_at` value cannot establish that a session is currently authorized.

Session permission grants are independently stored with grant and revocation timestamps. Existing source-bound action resolution checks request/session identity equality but cannot check a session lifecycle state that the schema does not contain.

## 2. Security objective

Make session authorization explicit and monotonic:
- A session is usable only while Core records it as active.
- Closing or revoking a session permanently prevents new preparation and approval review through that session.
- A closed/revoked session is never reactivated; a new session ID is required.
- Existing grants are revoked atomically when a session closes or is revoked.
- Historical records remain available for audit.
- Session lifecycle is independent of owner authentication and does not itself prove owner identity.

## 3. Proposed lifecycle states

V0.1 uses three persisted states:

- `active`: may create new tasks/preparations and may use active session grants, subject to all other Core checks.
- `closed`: normal explicit end of a session. No new task preparation, approval review, or grants.
- `revoked`: security/administrative termination. No new task preparation, approval review, or grants.

Allowed transitions:
- creation -> active;
- active -> closed;
- active -> revoked;
- closed/revoked -> no transitions.

No reopen, restore, or status downgrade is allowed. A replacement session always receives a new random session ID.

## 4. Expiry policy

Do not infer expiry from `last_active_at`.

V0.1 should not silently introduce idle or absolute expiry because the product has not selected those semantics. The schema may reserve a nullable `expires_at` field only if the migration contract and API guarantee:
- NULL means no automatic expiry configured;
- a non-NULL value is Core-issued, timezone-aware and immutable after creation;
- CoreClock health is required to enforce it;
- expired sessions are treated as unusable even before a background cleanup updates their status;
- cleanup is a separate audited maintenance action and is not required for fail-closed checks.

If the project chooses not to define expiry yet, omit `expires_at` entirely in V0.1 rather than adding a decorative field.

## 5. Proposed schema extension

A future migration should add:
- `status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','closed','revoked'))`;
- `lifecycle_version INTEGER NOT NULL DEFAULT 1 CHECK(lifecycle_version > 0)`;
- `closed_at TEXT NULL`;
- `closed_by TEXT NULL`;
- `termination_reason_code TEXT NULL`.

Constraints:
- active => closed_at/closed_by/reason all NULL;
- closed/revoked => closed_at and closed_by non-NULL; reason code required for revoked and optional/fixed for closed;
- lifecycle_version increments exactly once on the terminal transition;
- immutable session identity/source/privacy/created_at;
- no DELETE and no terminal-state update back to active.

The migration backfills all existing rows as active, version 1. This is a compatibility assumption, not proof of user presence. The migration must not invent a past close time.

The exact CHECK/trigger implementation and migration checksum must be tested against SQLite versions supported by CI before adoption.

## 6. Close/revoke transaction

A Core-owned repository operation must:

1. Validate the session ID and allowed terminal target.
2. Enter `BEGIN IMMEDIATE`.
3. Reload the session row and require status=active and expected lifecycle_version.
4. Obtain/revalidate one healthy CoreClock instant under the established Runtime boundary; do not accept arbitrary caller time.
5. Atomically transition the session to closed or revoked and increment lifecycle_version.
6. Revoke every currently active `session_permission_grants` row for that session, setting revoked_by/revoked_at to Core-authenticated actor and transaction time.
7. Append mandatory metadata-only audit bound to session ID, old/new status, lifecycle version and number of grants revoked.
8. Commit all changes together. Any audit/trigger/storage failure rolls back session and grant changes.

Repeated close/revoke requests must be idempotent only as a read-only report of the already-terminal state; they must not rewrite timestamps or duplicate audit. A conflict with an unexpected version/status fails closed.

No model, skill, plugin or untrusted caller can close/revoke another session by supplying an actor string. The actor must come from a Core-authenticated authority boundary.

## 7. Read and authorization requirements

Every operation that relies on a session must check `status='active'` in the same transaction as its own security-sensitive state change:
- task creation/step scheduling;
- source resolution and Safe Preview;
- source-bound Approval Review build and freshness check;
- production Action Preparation;
- grant issuance and grant use;
- approval challenge issue/redeem, if ever implemented;
- Outbox claim and dispatch revalidation.

A separate preflight SELECT is insufficient for a later write. A session may close between the check and the write.

For a read-only preview, use one consistent SQLite read snapshot and reject non-active sessions. For a privileged write, use `BEGIN IMMEDIATE` and repeat the check inside that transaction.

## 8. Outstanding records

Closing/revoking a session must invalidate, not silently rewrite, dependent records:
- active grants are revoked in the same transaction;
- pending approval review envelopes become stale because the source session is terminal and lifecycle_version changed;
- any future challenge bound to the session lifecycle version must be rejected at redemption;
- unclaimed Outbox work must fail its session revalidation before claim;
- already claimed/in-flight work follows the existing crash/reconciliation/cancellation protocol and must not be assumed safely stopped by changing a session row.

Do not bulk-change pending approval statuses in V0.1 unless a separate lifecycle decision specifies the exact state transition and audit semantics. The authoritative review/decision path must reject the terminal session regardless.

## 9. Adversarial tests

- Active session permits only operations otherwise authorized by Core.
- Closed/revoked session rejects new task preparation, preview, review, grant and dispatch claims.
- Session closure racing with a prepare/claim write yields one serialized outcome.
- Grant revocation and session transition are atomic under injected audit failure.
- A second close does not mutate timestamps/version or duplicate audit.
- Closed/revoked session cannot be reopened or downgraded.
- Wrong expected lifecycle version fails.
- Caller-supplied actor/time cannot bypass Runtime-authenticated actor/CoreClock.
- Session ID from another task/request fails exact binding.
- `last_active_at` changes do not alter authorization.
- Legacy migrated sessions are active only by explicit migration backfill; no fabricated close history.
- In-flight execution remains subject to receipt/recovery reconciliation, not optimistic cancellation assumptions.

## 10. Implementation gates

1. Confirm whether V0.1 should omit expiry or define a specific idle/absolute expiry policy.
2. Review audit actor semantics for session close/revoke and the existing owner-auth boundary.
3. Design migration and repository operation with expected-version concurrency.
4. Add same-transaction active-session checks to every relevant source/review/grant/dispatch boundary.
5. Add migration, rollback, revocation race, and no-side-effect tests.
6. Run all five GitHub Actions jobs and inspect each conclusion.
7. Update the session lifecycle contract before any production action preparation implementation.

## 11. Explicit non-goals

No owner identity enrollment, cross-device login, automatic idle timeout, session transfer, session restore, remote session API, UI, approval decision API, capability, Outbox, Worker, IPC, shell, network, provider/model egress, or action execution is added.
