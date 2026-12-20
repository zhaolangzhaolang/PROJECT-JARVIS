# Approval Review Envelope V0.1 — fixture implementation

## Status

Implemented as a read-only, fixture-only Core helper. The earlier implementation passed all five CI jobs; timestamp error-contract hardening is in progress in Actions run `50613144103`. Do not treat that latest change as CI-verified until all five jobs complete.

## Supported case

- Exact operation and skill: `jarvis.test.echo`, version `0.1`.
- Exact target: `dry-run://echo`.
- Exact safe scope: local-only, no resource permissions, no network, no external services.
- Exact review message schema: one bounded `message` field; the existing safe-preview validator rejects invalid Unicode, controls, bidi controls, overlong content and conservative secret-like patterns.
- Snapshot policy decision must be `approval_required`; the safe-preview verifier accepts both `allowed` for its original ephemeral fixture and `approval_required` for this review path.

## Builder contract

`build_echo_approval_review_envelope(repository, approval_id, canonical_input, now)` performs read-only SELECT operations inside one explicit SQLite read transaction and:

1. Requires one existing approval in `pending` state and a timezone-aware current time before expiry.
2. Rejects legacy/unbound approvals and missing snapshots.
3. Calls the repository's authoritative `_verify_bound_approval_snapshot` verifier.
4. Reconstructs and verifies the immutable Action Snapshot, then cross-checks approval columns and persisted snapshot-row identity.
5. Requires the exact echo fixture and `approval_required` policy state.
6. Rebuilds the inert preview from Core-supplied canonical input; the canonical parameter and data-scope digests must match the persisted snapshot.
7. Returns a frozen envelope whose digest binds approval ID/status, task/step, snapshot ID/digest, manifest, skill/version, created/expiry/generated times, policy metadata and the complete safe preview projection.

The builder rejects a connection that already has an active transaction; it owns and closes only the read transaction it starts (commit on success, rollback on failure). The authoritative snapshot verifier, approval row and snapshot row are therefore read under one SQLite snapshot. This prevents a mixed-version envelope during construction, but does not make the envelope current forever or authorize a later decision.\n\nThe envelope verifier rechecks the preview, duplicated binding fields, timezone-aware validity window and envelope digest.

## Security boundaries and limitations

- The canonical input is transient and supplied by the Core caller; this helper verifies its digests against the persisted snapshot. It does not recover data from hashes or ask a model to summarize anything.
- The current implementation does not persist preview content or raw action parameters/data scope.
- This is not a generic operation catalogue and does not support arbitrary skills, targets or parameter schemas.
- The helper is read-only: no status changes, audit writes, approval decisions, capability issuance, Outbox, dispatch, Worker, shell, IPC, UI, network, credential or model calls.
- The envelope is a review projection, not an approval authority. Existing owner-authenticated decision path is disabled fail-closed; no replacement decision path exists yet.
- `review_digest` is an unkeyed content-integrity checksum. It detects field changes when verified against the supplied digest, but it is not a signature, does not establish Core provenance, and does not prove that a trusted display showed the content to the owner. An attacker able to replace both the envelope and digest can recompute it.
- The verifier maps malformed, missing and timezone-naive envelope timestamps to stable `CoreValidationError` code `APPROVAL_REVIEW_TIMESTAMP_INVALID`; builder-side invalid timestamps remain `StorageError`.
- Review generation time must not precede approval creation time, both when building and when verifying an envelope.
- No UI decision controls may be added on the strength of this fixture implementation.

## Acceptance tests

Tests cover valid immutable output and no-write behavior; missing, legacy, expired and non-pending approvals; snapshot corruption; approval-to-snapshot mismatch; persisted row identity mismatch; canonical input mismatch; tampered envelope/preview; and naive timestamps.
