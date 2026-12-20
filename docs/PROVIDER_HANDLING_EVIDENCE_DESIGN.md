# Provider Data-Handling Evidence — Trust and Verification Design

Status: design only. No provider privacy claims have been imported, verified or approved. Every provider-handling dimension remains UNKNOWN until independently verified.

## Purpose

Owner approval is meaningful only when the owner can distinguish verified commitments from marketing text, adapter assertions, stale documents or unknown facts. A provider config entry or signed inference response is not evidence of data-handling practices.

Evidence is separate from endpoint identity, model capabilities, provider configuration and user approval.

## Claim dimensions

Represent each dimension independently:
- retention duration, deletion behavior and backup/log exceptions;
- training/model-improvement use, human review and opt-out scope;
- processing and storage regions, including failover and cross-region transfer;
- subprocessors, roles and onward disclosure;
- data categories (prompts, outputs, files, telemetry and support data);
- security controls and incident-notification commitments;
- applicable product, API/service, account/plan, organization type, region and effective terms.

Each claim has one of VERIFIED, CONTRADICTED, UNKNOWN, EXPIRED or CONFLICTED. Missing or ambiguous material is UNKNOWN. Conflicting sources are CONFLICTED. Neither state is treated as favorable.

## Immutable evidence record

A future record binds:
- evidence ID and revision;
- exact provider service/product/API surface;
- source document URI/title, retrieval time, exact artifact digest and media type;
- publisher identity and signer fingerprint, if cryptographically signed;
- signature algorithm and signed-statement digest;
- applicable account/plan/region and effective interval;
- claim values, exact source locations and claim-level digests;
- verifier version, trust-root revision and verification time;
- review state and supersession/revocation relationship.

Do not store credentials, prompts, model outputs or private payloads in evidence records. A public URL alone does not prove publisher identity, authenticity or applicability.

## Verification pipeline

1. Acquire an exact source artifact from an explicitly approved source. Acquisition is not verification.
2. Hash exact bytes before parsing; bound size, redirects, media types and parser resources.
3. Establish source authenticity through Core-owned trust policy. A domain string or self-asserted publisher is not proof.
4. Verify signature, signer status, validity interval, revocation and artifact binding where signatures exist.
5. Parse claims with a versioned deterministic extractor, preserving source locations and raw claim digests.
6. LLMs may help discover or summarize candidate text but cannot attest, verify, or set VERIFIED.
7. Require human review for ambiguity, exceptions, account/plan scope, conflicts and applicability.
8. Persist immutable claim decisions and metadata-only audit atomically.
9. Revalidate evidence at preview, approval and dispatch consumption. Expiry, withdrawal, contract change, signer revocation or supersession invalidates pending approvals.

## What a signature proves

A valid signature proves that a particular key signed particular bytes under the implemented signature scheme. It does not prove the key belongs to the provider, that the claims are true, that the document applies to this user's account/plan, or that actual operations comply. Those require separate trust-root enrollment, scope review and ongoing assurance.

Official-looking webpages, marketing statements, model-generated summaries and adapter-supplied JSON fields are not independently verified evidence.

## Owner-facing disclosure

The future approval UI must show each dimension separately: claim and plain-language meaning, source, exact product/plan scope, effective date, last verification, exceptions and conflicts. UNKNOWN/EXPIRED/CONFLICTED must be explicit. Do not use a single green "provider trusted" badge that hides uncertainty.

If a required dimension is UNKNOWN, EXPIRED or CONFLICTED, policy denies private cloud approval by default. Owner approval cannot convert unknown facts into verified facts or waive a hard policy denial.

## Revocation and freshness

Evidence is immutable and revisioned. Changed terms, expired intervals, revoked trust roots, changed product scope or material contradiction create a new evidence state and invalidate previews/approvals bound to old digests. Revalidation occurs inside the same protected transaction as each durable preview, approval and dispatch-intent transition.

## Required tests

- Missing, stale, revoked, invalidly signed, wrong-scope and conflicting evidence never becomes VERIFIED.
- A valid signature over a document with ambiguous applicability is not automatically an approved claim.
- Model/adapter/provider output cannot create or elevate evidence.
- Evidence revision/digest change invalidates preview and approval.
- Every claim is bound to exact service, product/plan, account scope and effective interval.
- Audit/storage failure leaves no partial evidence decision.
- Initial verifier tests perform no network retrieval or external model call.

## Explicit non-goals

No provider retention period, training-use status, region, subprocessor list, legal guarantee or compliance claim is asserted here. No automatic scraping, web fetch, model-based attestation, credential access or provider network call is enabled.
