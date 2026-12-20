# Read-only Approval Inbox Projection V0.1

## Status

Design for a read-only projection over existing `approvals` and `action_snapshots` records. No table, migration, approval mutation, capability, dispatch or execution path is added.

## Purpose

Provide a bounded, deterministic view for a future trusted local owner interface. Show enough exact Action Snapshot metadata to support informed review without exposing raw parameters, prompts, credentials or arbitrary model text.

## Read contract

- Core-owned repository read method with bounded `limit` (1..256), optional status filter from a fixed allowlist, and a timezone-aware `now` supplied by Core.
- Query only existing approval tickets and referenced Action Snapshot rows.
- Never open a new connection, begin a write transaction, mutate status, append audit, extend expiry, or consume a ticket.
- Pending tickets expired at `now` are projected as a derived display state; the read itself must not persist expiry. The existing authenticated decision path remains responsible for durable expiry transition.
- Deterministic order: pending first, then risk level (L3, L2, L1), creation time, and approval ID. No caller-supplied SQL, column names, sort expressions or arbitrary status values.
- Verify each persisted Action Snapshot digest and every approval-to-snapshot binding before returning it. Corruption fails closed; do not silently omit the broken record.

## Allowlisted projection fields

Each immutable item may contain approval/task/step IDs, status, created/expiry timestamps, derived time-to-expiry, skill ID/version, operation, target reference, manifest and snapshot digests, privacy, risk, reversibility, policy decision, parameter digest, data-scope digest, and stable warnings derived only from Core-validated fields.

Never include raw parameter JSON, data-scope JSON, task prompt, model rationale, tool arguments, credentials, owner signatures, challenge data, capability tokens, outbox payloads, arbitrary exception strings or provider responses. The existing Action Snapshot stores digests rather than raw parameter/data-scope values; the inbox must not pretend digests are a complete human-readable preview.

## Integrity and safety rules

- Reuse existing `_verify_bound_approval_snapshot` logic; do not create a weaker parallel binding check.
- Recompute snapshot JSON digest and validate exact approval-row binding before projection.
- Return frozen immutable DTOs and tuples; no mutable row dictionaries or SQLite objects escape.
- Enforce hard result limit and fixed enums. Reject bool-as-int limits.
- Read path must be side-effect-free: tests compare `conn.total_changes`, approval rows, audit count and database bytes/mtime where applicable.
- Projection is informational only. It is not an approval, capability, policy decision, authorization token or permission grant.

## Trusted UI boundary

The future local UI must render source text as inert text, distinguish verified Core metadata from untrusted descriptive content, clearly display risk/privacy/reversibility/expiry, and require explicit owner-authenticated decision. No browser/remote UI, model-driven click, or notification callback may call the decision API without normal owner authentication.

A full human-readable preview requires a separate Core-generated, bounded, redacted preview contract. Do not reconstruct raw arguments from digests or trust a model-generated summary as the exact action.

## Required tests

- Empty, pending, approved, rejected and expired-pending projections.
- Fixed status allowlist and limit boundaries.
- Deterministic ordering.
- Exact snapshot digest and all approval binding checks.
- Tampered/missing snapshot fails closed.
- Immutable DTOs and no raw parameters/data-scope/prompt/credential fields.
- No writes, audit events, status transitions or ticket consumption.
- Legacy tickets without snapshots remain visibly marked as lacking an exact snapshot and are never presented as fully verified.

## Explicit non-goals

No migration, GUI, notification, owner enrollment, approval decision API change, remote approval, delegated approver, automatic expiry mutation, capability issuance, Worker, shell, IPC, network or provider execution.