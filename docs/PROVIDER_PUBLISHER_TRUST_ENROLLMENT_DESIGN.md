# Provider Publisher Trust Enrollment — Owner-Gated Design

Status: design only. No publisher key is enrolled and no trust-root mutation API or UI exists. The current publisher trust snapshot must remain empty.

## Security objective

A publisher public key can influence whether a provider evidence statement is authenticated. Adding or replacing that key is therefore a privileged trust-root mutation, not ordinary provider configuration. Neither a model, adapter, provider response, imported document, plugin, browser page nor caller-supplied trust snapshot may enroll or modify a publisher key.

## Existing building blocks

- Core owner authentication uses Ed25519 challenge-response and a short-lived sealed `AuthenticatedPrincipal`.
- `OwnerAuthenticationService.require_current_owner` checks the live durable owner identity and exact key fingerprint.
- Existing privileged owner-review writes validate the owner inside a `BEGIN IMMEDIATE` transaction and commit the protected mutation plus audit atomically.
- `ProviderPublisherTrustRecord` binds publisher/provider/service/product/account-plan scope, public-key fingerprint, trust-root revision, validity interval and revocation state.
- `verify_provider_evidence_statement` verifies exact canonical statement bytes only against a supplied trust snapshot. It does not enroll keys or elevate claim-review status.

These pieces are primitives, not a completed publisher enrollment workflow.

## Enrollment is a two-channel operation

The owner must review and confirm a proposed key through trusted local UI, while publisher identity is independently confirmed through a separate provider-controlled channel. A signature over a document cannot be the sole proof that the signing key belongs to the named provider.

The local UI must show, without truncation:
- publisher, provider and service identifiers;
- exact product and account/plan scope;
- public-key fingerprint (SHA-256) and key algorithm;
- independently verified provenance for how the fingerprint was obtained;
- proposed trust-root revision, validity interval and permitted statement purpose;
- whether this is a first enrollment, rotation, scope expansion or replacement;
- consequences: the key may authenticate evidence statements but cannot by itself make their claims VERIFIED.

The independent channel must be acquired outside the document being authenticated. Acceptable mechanisms must be selected and documented per provider (for example, a separately authenticated provider security portal or a documented key publication channel with independently validated origin). A copied fingerprint from the same unsigned webpage/document is not independent confirmation.

## Proposed state machine

1. `PROPOSED`: candidate key and exact scope are staged but have no authority.
2. `PROVENANCE_CHECKED`: independent channel evidence is captured, hashed and reviewed. This still grants no trust.
3. `OWNER_CONFIRMED`: trusted local UI displays the exact fingerprint/scope and receives an explicit owner confirmation bound to the proposal digest and current owner key fingerprint.
4. `ACTIVE`: Core atomically commits the immutable trust record, new trust-root revision and metadata-only audit.
5. `REVOKED`: irreversible state. A replacement key is a new record/revision; revoked records cannot be reactivated.
6. `EXPIRED`: key validity interval has ended. Expiry is evaluated at verification time; no new statements authenticate.

Any change to public key, provider/service/product/plan scope, purpose, validity interval or provenance creates a new proposal digest and requires fresh provenance review and owner confirmation.

## Transaction and authorization requirements

- Owner authentication must be current and bound to the exact proposal digest, not merely to a generic "approve" button.
- Re-read active owner identity and key fingerprint inside the same `BEGIN IMMEDIATE` transaction that checks proposal version, trust-root revision and audit capacity.
- The owner-confirmation receipt must be single-use, short-lived, Core-sealed, and bound to the exact proposal digest, owner key fingerprint and trust-root revision.
- Reject stale owner principal, owner-key revocation, proposal mutation, duplicate key/scope, stale trust-root revision, expired validity and already-consumed confirmation.
- Commit trust record + trust-root revision + audit atomically. Any failure rolls back all three.
- Revocation must be one-way and atomic with audit. A revoked key cannot be reactivated; rotation enrolls a new key.
- A trust-root change invalidates dependent publisher verification snapshots and any pending evidence review/egress preview/approval.
- No filesystem, network, UI callback or external provider operation is performed while the SQLite write transaction is open. Gather and review provenance before entering the transaction; revalidate the immutable proposal digest inside it.

## Persistence model (future migration)

Use dedicated tables, not provider configuration:
- `provider_publisher_trust_roots`: immutable key/scope records, unique key fingerprint + exact scope, revision, validity, status, provenance digest, owner reviewer and timestamps.
- `provider_publisher_trust_state`: singleton monotonic trust-root revision, updated with compare-and-swap.
- `provider_publisher_enrollment_proposals`: immutable proposal digest and provenance review metadata; mutable state only through constrained one-way transitions and one-time confirmation consumption.
- `provider_publisher_trust_audit`: append-only metadata-only events.

Database triggers must prohibit key/scope mutation, deletion, reactivation of revoked records and update/delete of audit history. Foreign keys must prevent removing evidence needed to explain trust decisions.

Do not persist owner principals, private keys, raw signatures beyond what is needed for evidence provenance, or secrets in these tables.

## Evidence verification and claim review remain separate

Even after a publisher key is ACTIVE:
- verify the exact detached signature against the exact trusted scope and current trust-root revision;
- acquire the referenced source artifact through an explicitly approved source pipeline and compare exact bytes to `source_sha256`;
- review product/account/plan/region applicability, exceptions, effective dates and contradictions;
- record a separate immutable claim-review decision for each handling dimension;
- require human review for ambiguous or high-impact claims.

A successful signature must never automatically add an evidence digest to the VERIFIED set. The current claim trust snapshot remains empty until the separate review workflow exists.

## Required tests

- No local owner confirmation, no independent provenance, or wrong owner key: enrollment denied.
- Model/adapter/browser/provider response cannot stage or activate a trust root.
- Proposal mutation after display invalidates confirmation.
- Confirmation replay and concurrent double enrollment yield at most one commit.
- Owner revocation racing enrollment is serialized; stale principal cannot commit.
- Trust-root revision compare-and-swap rejects stale proposals.
- Scope mismatch, wrong fingerprint, expired key and duplicate key/scope fail closed.
- Revocation is irreversible; replacement is a new key and revision.
- Audit failure rolls back trust record and revision.
- Trust-root change invalidates old verification snapshots and pending egress previews.
- No network, provider SDK, credential read, model request or dispatch occurs in enrollment tests.

## Explicit non-goals

No publisher is trusted today. No key is enrolled. No local trusted approval UI or independent provider-key provenance pipeline exists. Do not implement a production enrollment function until those two trusted channels and transaction-scoped owner confirmation are available.
