# Action Snapshot V0.2 — Live Evidence Availability Audit

Date: 2026-12-20  
Scope: read-only inspection of the current default-branch migrations and Core source.  
Status: audit/design only; no schema or runtime changes.

## Executive finding

The pure V0.2 canonical/typed verifier is now implemented, but the current database schema cannot yet supply every evidence field required by the proposed production snapshot. A live verifier must not fabricate missing revisions, lifecycle state, catalogue identity, policy configuration, or clock evidence. Production V0.2 preparation therefore remains blocked; no Migration 014 is introduced by this audit.

## Evidence availability matrix

| Evidence | Current source | Available now | Missing / limitation |
|---|---|---|---|
| Request identity | requests + tasks | request_id, session_id, task_id, task version | task_steps does not carry request_id directly; resolve through task relationship |
| Step proposal | task_steps | step_id, task_id, skill_id/version, status, exact input_json text, idempotency_key, timestamps | no step_version column; do not substitute updated_at for a monotonic revision without a defined contract |
| Session | sessions | session_id, privacy_mode, created_at, last_active_at | no lifecycle status or lifecycle_version; row existence does not prove active lifecycle |
| Grants | session_permission_grants | grant_id, session_id, permission_type, scope, granted_at, revoked_at | no revision, no explicit expiry; expiry cannot be inferred |
| Skill catalogue/operation | fixture catalogue in action_source.py | one inert echo fixture constant | no persisted production operation catalogue, schema revision, entry digest or renderer registry |
| Skill registry | skill_registry | manifest_json/digest, artifact_digest, provenance_id, publisher_kind, verification/lifecycle statuses | no separate immutable registry revision |
| Provenance | skill_provenance_records | manifest/artifact digests, signature, signer key, signed statement, verifier, decision, evidence digest, verified_at | verifier must cryptographically revalidate signature and live trust-root validity; digest syntax alone is insufficient |
| Publisher trust root | skill_trust_roots + events | key identity/fingerprint, public key, publisher, status, valid interval, revocation events | no explicit trust-root revision; current status/events must be read in one consistent snapshot |
| Owner skill review | skill_owner_reviews | review/provenance/skill IDs, exact manifest/artifact/evidence digests, decision, reviewer, reviewed_at | immutable row exists, but live join parity and current decision must be checked |
| Policy | Core policy code | current deterministic policy implementation | no persisted policy schema/revision/config digest or engine identity record identified in migrations |
| CoreClock | runtime CoreClock | process-local epoch, wall time, monotonic observation and health | no persistent source; capture a live immutable observation during prepare and recheck before commit, never synthesize from DB timestamps |

## Required implementation gates

1. Define additive schema contracts for session lifecycle/version, step version, grant revision/expiry semantics, production operation catalogue, and policy configuration revision. Do not infer these from unrelated columns.
2. Define how catalogue entries and preview renderers become Core-owned, immutable and versioned before any production operation is eligible.
3. Implement a read-only evidence loader that runs inside one caller-owned SQLite read transaction and returns only typed raw records; it must not write, decide, refresh, or execute.
4. Independently verify provenance signature bytes against the referenced publisher public key and current trust-root status/validity/revocation; cross-check every manifest/artifact/evidence digest and owner-review binding.
5. Define revision semantics and invalidation rules for every mutable source. Any absent, ambiguous, stale or unsupported evidence returns a stable fail-closed result.
6. Only after the above, implement production snapshot construction in one atomic transaction with audit. Migration 014 must be additive and preserve all V0.1 rows byte-for-byte.

## Explicit non-goals

This audit does not add Migration 014, create a production catalogue, enroll publisher keys, create owner reviews, change approval decisions, enable capability/Outbox/dispatch, start workers, add IPC/shell, call network/provider/model APIs, or execute skills.

The current pure V0.2 verifier remains structural/integrity validation only. It cannot authenticate source records or prove that the referenced evidence exists in the live database.
