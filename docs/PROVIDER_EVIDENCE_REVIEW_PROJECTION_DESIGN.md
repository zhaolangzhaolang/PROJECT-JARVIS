# Provider Evidence Review Projection V0.1

Status: pure diagnostic projection implemented; no review-decision mutation or owner approval workflow exists.

## Purpose

Provider evidence has three independent proof/review dimensions:
1. **Artifact integrity** — exact imported bytes match the source digest bound to the evidence record.
2. **Publisher signature authenticity** — an enrolled key in a Core-owned trust snapshot signed the exact canonical evidence statement for the exact scope and trust-root revision.
3. **Claim review** — a separate Core-owned review snapshot contains an explicit decision for the exact individual claim.

The projection combines those inputs without creating any of them.

## Implemented

- `provider_claim_digest` binds the evidence digest, exact dimension, statement text and source locator.
- `ProviderClaimReviewSnapshot` is immutable and rejects malformed or overlapping VERIFIED/CONTRADICTED/CONFLICTED/REVOKED memberships.
- `project_provider_evidence_review` validates receipt-to-evidence ID/revision/digest/source hash/media type binding and signature-result-to-evidence publisher/fingerprint/statement digest binding.
- A claim is projected VERIFIED only if its exact claim digest is explicitly in the review snapshot AND source artifact integrity passes AND publisher signature authentication passes.
- Missing evidence, receipt mismatch, signature mismatch or absent review membership yields UNKNOWN.
- Explicit CONTRADICTED, CONFLICTED and REVOKED decisions remain distinct and are never overwritten by the other gates.
- Each claim is projected independently; a reviewed retention statement cannot make training use or subprocessors verified.

## Authority boundary

These are immutable data-transfer objects and a pure projection, not a security sandbox. Python callers able to construct or replace objects inside the Core process can fabricate them. Production integration must only supply receipts produced by the Core-owned artifact verifier and signature verifier, and a claim-review snapshot loaded from a protected Core-owned durable store after authenticated owner review. The current review snapshot is empty; no claim is VERIFIED.

No API to create or mutate a claim-review decision is included in this version. No owner identity, SQLite transaction, UI, network acquisition, provider SDK, credential read, model call or dispatch is performed.

## Required next gates

- Design and implement durable per-claim owner review decisions, binding owner identity, exact evidence and claim digests, review rationale code, timestamp and review revision.
- Revalidate current owner identity inside the same SQLite write transaction that commits the review decision and metadata-only audit.
- Support append-only correction/supersession and explicit revocation; never mutate historical decisions.
- Require source artifact and signature verification to be independently current before any final VERIFIED projection.
- Build a trusted complete-source viewer so the owner can inspect exact evidence, not only model-extracted excerpts.
- Keep any future acquisition/parsing pipeline offline until origin authentication, parser resource limits and exact source locators are designed.
