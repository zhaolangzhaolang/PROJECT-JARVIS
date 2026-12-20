"""Pure, fail-closed projection of provider evidence review gates.

This module does not create review decisions or trust roots. A claim can be
reported VERIFIED only when a Core-supplied claim-review snapshot explicitly
contains its exact digest AND the exact source artifact and publisher signature
receipts match the same evidence record.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json

from .provider_evidence_artifact import ProviderArtifactIntegrityReceipt
from .provider_handling_evidence import (
    ProviderHandlingDimension,
    ProviderHandlingEvidence,
)
from .provider_source_authenticity import ProviderSourceSignatureResult


class ProviderClaimReviewError(ValueError):
    """Stable provider claim review projection error."""


class ProviderClaimDecision(StrEnum):
    VERIFIED = "verified"
    CONTRADICTED = "contradicted"
    CONFLICTED = "conflicted"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ProviderClaimReviewSnapshot:
    revision: int
    verified_claim_digests: frozenset[str]
    contradicted_claim_digests: frozenset[str] = frozenset()
    conflicted_claim_digests: frozenset[str] = frozenset()
    revoked_claim_digests: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if type(self.revision) is not int or self.revision < 1:
            raise ProviderClaimReviewError("INVALID_CLAIM_REVIEW_REVISION")
        groups = (
            self.verified_claim_digests,
            self.contradicted_claim_digests,
            self.conflicted_claim_digests,
            self.revoked_claim_digests,
        )
        if any(not isinstance(group, frozenset) for group in groups):
            raise ProviderClaimReviewError("INVALID_CLAIM_REVIEW_SNAPSHOT")
        flattened: list[str] = []
        for group in groups:
            if any(
                not isinstance(value, str) or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
                for value in group
            ):
                raise ProviderClaimReviewError("INVALID_CLAIM_REVIEW_DIGEST")
            flattened.extend(group)
        if len(flattened) != len(set(flattened)):
            raise ProviderClaimReviewError("CONFLICTING_CLAIM_REVIEW_STATES")


@dataclass(frozen=True, slots=True)
class ProviderClaimReviewItem:
    dimension: ProviderHandlingDimension
    claim_digest: str
    decision: ProviderClaimDecision
    source_integrity_passed: bool
    publisher_signature_authenticated: bool
    review_snapshot_revision: int


@dataclass(frozen=True, slots=True)
class ProviderEvidenceReviewProjection:
    evidence_id: str
    evidence_revision: int
    evidence_sha256: str
    source_integrity_passed: bool
    publisher_signature_authenticated: bool
    review_snapshot_revision: int
    claims: tuple[ProviderClaimReviewItem, ...]


def provider_claim_digest(
    evidence: ProviderHandlingEvidence,
    dimension: ProviderHandlingDimension,
) -> str:
    """Hash exact evidence identity plus one dimension's exact statement/locator."""
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderClaimReviewError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(dimension, ProviderHandlingDimension):
        raise ProviderClaimReviewError("INVALID_EVIDENCE_DIMENSION")
    matches = [claim for claim in evidence.claims if claim.dimension is dimension]
    if len(matches) != 1:
        raise ProviderClaimReviewError("CLAIM_DIMENSION_NOT_UNIQUE")
    claim = matches[0]
    canonical = json.dumps(
        {
            "version": 1,
            "evidence_sha256": evidence.evidence_sha256,
            "dimension": dimension.value,
            "statement": claim.statement,
            "source_locator": claim.source_locator,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def project_provider_evidence_review(
    evidence: ProviderHandlingEvidence,
    *,
    artifact_receipt: ProviderArtifactIntegrityReceipt | None,
    signature_result: ProviderSourceSignatureResult | None,
    review: ProviderClaimReviewSnapshot,
) -> ProviderEvidenceReviewProjection:
    """Project independently supplied gates; never infer or create trust."""
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderClaimReviewError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(review, ProviderClaimReviewSnapshot):
        raise ProviderClaimReviewError("CLAIM_REVIEW_SNAPSHOT_REQUIRED")

    integrity_ok = (
        isinstance(artifact_receipt, ProviderArtifactIntegrityReceipt)
        and artifact_receipt.integrity_status == "exact_bytes_match"
        and artifact_receipt.evidence_id == evidence.evidence_id
        and artifact_receipt.evidence_revision == evidence.evidence_revision
        and artifact_receipt.evidence_sha256 == evidence.evidence_sha256
        and artifact_receipt.artifact_sha256 == evidence.source_sha256
        and artifact_receipt.media_type == evidence.media_type.lower()
    )
    signature_ok = (
        isinstance(signature_result, ProviderSourceSignatureResult)
        and signature_result.authenticated is True
        and signature_result.status == "signature_authenticated"
        and signature_result.publisher_id == evidence.publisher_id
        and signature_result.key_fingerprint == (evidence.signer_fingerprint or "")
        and signature_result.statement_sha256 == evidence.evidence_sha256
    )

    items: list[ProviderClaimReviewItem] = []
    for claim in evidence.claims:
        digest = provider_claim_digest(evidence, claim.dimension)
        if digest in review.revoked_claim_digests:
            decision = ProviderClaimDecision.REVOKED
        elif digest in review.contradicted_claim_digests:
            decision = ProviderClaimDecision.CONTRADICTED
        elif digest in review.conflicted_claim_digests:
            decision = ProviderClaimDecision.CONFLICTED
        elif (
            digest in review.verified_claim_digests
            and integrity_ok
            and signature_ok
        ):
            decision = ProviderClaimDecision.VERIFIED
        else:
            decision = ProviderClaimDecision.UNKNOWN
        items.append(ProviderClaimReviewItem(
            dimension=claim.dimension,
            claim_digest=digest,
            decision=decision,
            source_integrity_passed=integrity_ok,
            publisher_signature_authenticated=signature_ok,
            review_snapshot_revision=review.revision,
        ))

    return ProviderEvidenceReviewProjection(
        evidence_id=evidence.evidence_id,
        evidence_revision=evidence.evidence_revision,
        evidence_sha256=evidence.evidence_sha256,
        source_integrity_passed=integrity_ok,
        publisher_signature_authenticated=signature_ok,
        review_snapshot_revision=review.revision,
        claims=tuple(items),
    )
