# Provider Evidence Source Authenticity — Offline Verification Design

Status: offline Ed25519 statement-signature verifier and tests implemented. No publisher key is enrolled, no provider source is fetched, and no evidence claim is approved.

## Separate trust questions

JARVIS keeps three distinct questions separate:

1. **Statement authenticity:** Did a key already present in a Core-owned publisher trust snapshot sign these exact structured evidence bytes?
2. **Publisher identity and scope:** Has the key been independently enrolled as belonging to the named publisher, provider service, product and account/plan scope?
3. **Claim review:** Are the claims accurate, complete, applicable and sufficient for the user's actual service/account?

A successful signature check answers only question 1, conditional on the integrity of the Core-owned trust snapshot. It does not answer questions 2 or 3. It does not establish legal effect or operational compliance.

## Implemented offline primitive

`jarvis_core/provider_source_authenticity.py` provides:
- immutable publisher trust records binding publisher, provider, service, exact product and account/plan scope, Ed25519 public key fingerprint, trust-root revision, validity interval and revocation state;
- immutable trust snapshots with duplicate-record rejection;
- strict Base64 and 32-byte Ed25519 public-key validation;
- SHA-256 fingerprint recomputation and exact signer-fingerprint matching;
- Ed25519 verification over the exact canonical evidence statement bytes;
- explicit outcomes for authenticated signature, invalid signature, untrusted signer/scope, revoked key, expired key and stale trust snapshot.

The statement binds the evidence record, including the digest of the cited source artifact and exact claim excerpts/locators. The verifier does not fetch or independently hash the original source artifact. A future acquisition pipeline must compare exact retrieved bytes against `source_sha256` before parsing or review.

The trust snapshot must be held and supplied by trusted Core composition. A caller, model, adapter or evidence record must never be allowed to add publisher keys or mark them trusted. The current trust snapshot is empty and no real publisher key exists.

## Claim review remains separate

The signature verifier never writes to or populates `ProviderEvidenceTrustSnapshot`. A signed statement must still pass scope/applicability review, source artifact digest verification, effective-date review, exception/conflict analysis and owner-facing disclosure. The current claim status remains UNKNOWN unless a separate Core-owned review workflow explicitly records a decision. A valid signature must never automatically set claim status to VERIFIED.

## Publisher key enrollment requirements (not implemented)

Before any real provider key is trusted:
- require a separate, authenticated owner action in trusted local UI;
- verify the key fingerprint through an independently obtained provider-controlled channel, not through the same signed document alone;
- bind key to exact publisher/provider/service/product/account-plan scope and permitted statement purpose;
- record provenance, enrollment reviewer, trust-root revision, validity, expiry and revocation status;
- require a second independent confirmation for high-impact trust-root changes;
- make revocation immediate for subsequent verification and invalidate dependent previews/approvals;
- prevent models, adapters, provider responses and general config writes from mutating trust roots.

No provider key should be preloaded based on a guess or public marketing page.

## Required next tests and controls

- Trust-root mutation is owner-authenticated, transaction-scoped and audited.
- Key rotation creates a new revision; old signatures remain historically attributable but cannot authorize new previews.
- Re-enrollment, revocation races and concurrent preview/approval operations are serialized with durable state.
- Publisher key and evidence statement must match exact service/product/account/region scope.
- The original source artifact digest is checked against exact bytes before any claim parser is trusted.
- Unknown, expired, contradicted or conflicted claim dimensions continue to deny private cloud approval.
- No network retrieval, provider API, credential access, model call or dispatch occurs in offline verifier tests.

## Explicit non-goals

No provider publisher identity is asserted. No key is enrolled. No provider document or claim is verified. This module performs cryptographic signature checking only and is not a legal/compliance certification.
