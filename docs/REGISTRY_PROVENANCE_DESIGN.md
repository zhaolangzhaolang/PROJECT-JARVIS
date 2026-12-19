# JARVIS Skill Registry Provenance Design V0.1

## 1. Security objective

A skill may be dispatched only when its exact version has passed a trusted provenance and artifact-integrity review, is explicitly enabled, and still matches the immutable Action Snapshot. A manifest's own `publisher` field is an untrusted claim, not proof of identity.

Neither a model, skill, plugin, caller, nor ordinary registration API may set `verification_status=verified` or `lifecycle_status=enabled`.

## 2. Trust states

- `staged / pending_review`: untrusted metadata and package are quarantined; never executable.
- `verified / disabled`: provenance and package checks passed, but an administrator has not enabled the exact version.
- `verified / enabled`: eligible for policy evaluation and dispatch, subject to per-session grants and per-action approval.
- `rejected`, `revoked`, or `disabled`: never dispatchable.

Transitions are monotonic where appropriate. A new package digest or manifest digest is a new immutable version/revision and requires fresh review; it must not silently inherit approval.

## 3. Evidence required for verification

Every verification record must bind:

1. Exact skill ID and semantic version.
2. Canonical Manifest SHA-256.
3. Immutable package/artifact SHA-256, measured by Core after download or receipt.
4. Publisher identity and signing-key fingerprint.
5. Signature algorithm and signature over a canonical statement containing the Manifest digest, artifact digest, version, and release identity.
6. Source repository and immutable commit/tag reference, where applicable.
7. Dependency lockfile digest and build/provenance attestation when supplied.
8. Verification tool/version, verification timestamp, verifier identity, and decision.
9. Review findings, permissions requested, network/data handling declarations, and sandbox requirements.

Missing evidence is not inferred. A publisher string, repository URL, release page, or self-reported checksum alone is insufficient.

## 4. Trust roots and signature policy

- Use the maintained `cryptography` package and the fixed Ed25519 profile for V0.1. Do not implement cryptography manually or allow algorithm negotiation.
- Trust roots are provisioned out-of-band by the product owner and stored using Windows-protected key material or a dedicated trust store. Skills cannot add or replace trust roots.
- Third-party keys require explicit owner trust and a recorded fingerprint; key rotation and revocation are first-class records.
- Built-in skills are verified against a release manifest embedded in a signed JARVIS distribution, not merely because `publisher.kind` says `builtin`.
- Verification must be reproducible offline once the package and trust bundle are available.

## 5. Package quarantine and parsing

- Receive artifacts into a non-executable quarantine directory.
- Enforce compressed and expanded size limits, file-count limits, path traversal rejection, duplicate path rejection, and symlink/reparse rejection during archive inspection.
- Never import, load, or execute package code to inspect it.
- Compute artifact digest over the exact immutable bytes before review.
- Parse Manifest with strict schema validation and canonical serialization. Reject unknown protocol versions and malformed permission declarations.
- Preserve the exact artifact bytes and evidence references for audit; do not rewrite a package after signature verification.

## 6. Review and activation

Verification and enablement are separate decisions:

1. Core stages metadata and package references as pending review.
2. A trusted verifier checks signatures, trust chain, digests, package structure, Manifest schema, dependency/provenance evidence, and policy restrictions.
3. Core writes a signed/structured verification attestation and moves the exact digest to `verified / disabled` in one audited transaction.
4. The owner reviews requested permissions, data handling, and sandbox constraints.
5. An explicit enable action moves only that exact verified digest to `verified / enabled`, with a mandatory audit record.
6. Any content change, key revocation, vulnerability finding, or owner revocation disables the version and prevents subsequent claims.

Verification never grants a session permission. Enabling never approves an action. Session grants and per-action approvals remain independent gates.

## 7. Runtime dispatch revalidation

Immediately before Outbox claim, Core rechecks:

- exact skill ID/version exists and remains verified + enabled;
- canonical Manifest digest equals the approved Action Snapshot digest;
- current active Session Permission grants still cover every declared Manifest scope;
- action target remains inside the declared permission scope;
- Capability, approval, invocation, outbox, task and step bindings remain exact.

All checks and one-time Capability consumption/Outbox claim must share one SQLite transaction. Any failure rolls back and launches no worker.

## 8. Revocation and audit

Revocation must atomically disable the exact skill version and append an audit event. It must not delete prior verification evidence. Active tasks that have not claimed an Outbox are blocked at the next claim; already claimed work is treated as in-flight and must follow cancellation/reconciliation rules.

Audit records must include evidence references and digests, not secret signing keys or bearer tokens. Private keys are never stored in SQLite, repository files, logs, or skill packages.

## 9. Implementation gates

Do not implement a production activation API until all are decided and tested:

- supported artifact format and safe extraction policy;
- trust-root provisioning, key rotation and revocation;
- signature envelope and canonical signed statement format;
- built-in release trust model;
- evidence schema and audit retention;
- explicit owner review/enable UX;
- migration and rollback behavior;
- negative tests for altered manifest, altered artifact, wrong signer, revoked key, stale signature, path traversal, archive bombs, duplicate entries, and attempts to self-assert verified status.

Until then, the safe behavior is intentional: staged skills remain non-executable and the Dispatcher rejects them.
## 10. Implemented schema foundation (not a verifier)

The repository now contains:

- `schemas/provenance-v0.1.schema.json`: Draft 2020-12 contracts for TrustRoot, SignedReleaseStatement, and VerificationRecord. V0.1 fixes the supported signature profile to Ed25519; no alternative algorithm negotiation is accepted.
- `database/006_skill_provenance.sql`: public trust-root records, append-only trust-root events, immutable provenance evidence records, and optional registry bindings to artifact digest/provenance ID. Private keys are explicitly not stored.
- `jarvis_core/provenance.py`: canonical JSON encoding, SHA-256 digest construction, strict Base64 length/canonical checks, public-key fingerprint validation, and evidence digest validation.
- `tests/test_provenance.py`: positive and tampering/shape rejection tests.

This is a storage and validation foundation only. The current helper does **not** cryptographically verify Ed25519 signatures, inspect/download artifacts, safely unpack packages, establish publisher identity, or move registry rows to verified/enabled. A syntactically valid VerificationRecord is not proof that verification occurred. Do not expose a production activation API based on these helpers.

## 11. Ed25519 verification helper

`jarvis_core/provenance.py` now includes an Ed25519 verification path using the maintained `cryptography` package. It verifies the signature over the canonical UTF-8 JSON release statement, binds publisher ID and key fingerprint to the trust root, checks the root's trusted/revoked status and validity interval, and fails closed if the crypto dependency is unavailable.

Migration 007 makes revocation one-way: a revoked key cannot be reactivated; a replacement key must be registered as a new trust root with a new identity. It also enforces encoded public-key and signature lengths at insertion.

This still does not prove artifact provenance by itself. The verifier must independently hash exact quarantined artifact bytes, validate the manifest digest against the staged Manifest, inspect package contents safely, and only then create the immutable evidence record. The CI result for the full implementation must be recorded after both Linux and Windows jobs pass.
