"""Read-only, byte-preserving bundle for a future provider evidence viewer.

This module prepares data only. It does not render HTML, parse documents, fetch
sources, establish trust, collect owner decisions, or authorize egress. All
artifact bytes and metadata remain untrusted presentation data.
"""
from __future__ import annotations

from dataclasses import dataclass

from .provider_evidence_artifact import (
    ProviderArtifactIntegrityReceipt,
    verify_provider_source_artifact,
)
from .provider_evidence_review import (
    ProviderClaimReviewSnapshot,
    ProviderEvidenceReviewProjection,
    project_provider_evidence_review,
)
from .provider_handling_evidence import ProviderHandlingEvidence
from .provider_evidence_text import (
    ProviderEvidenceTextView,
    build_provider_evidence_text_view,
)
from .provider_source_authenticity import ProviderSourceSignatureResult


class ProviderEvidenceViewerError(ValueError):
    """Stable read-only viewer bundle validation error."""


@dataclass(frozen=True, slots=True)
class ProviderEvidenceViewerBundle:
    """Immutable presentation payload; not a trust or approval object."""

    evidence: ProviderHandlingEvidence
    evidence_canonical_bytes: bytes
    artifact_bytes: bytes
    artifact_receipt: ProviderArtifactIntegrityReceipt
    text_view: ProviderEvidenceTextView | None
    signature_result: ProviderSourceSignatureResult | None
    review_projection: ProviderEvidenceReviewProjection
    source_uri: str
    provider_id: str
    service_id: str
    product_scope: str
    account_plan_scope: str
    region_scope: str
    effective_from: str
    effective_until: str
    publisher_id: str
    signer_fingerprint: str | None
    evidence_trust_root_revision: int
    signature_trust_snapshot_revision: int | None


def build_provider_evidence_viewer_bundle(
    evidence: ProviderHandlingEvidence,
    *,
    artifact_bytes: bytes,
    media_type: str,
    signature_result: ProviderSourceSignatureResult | None,
    review: ProviderClaimReviewSnapshot,
) -> ProviderEvidenceViewerBundle:
    """Build a bounded, exact-byte bundle without decoding or truncating source."""
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderEvidenceViewerError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(artifact_bytes, bytes):
        raise ProviderEvidenceViewerError("SOURCE_ARTIFACT_BYTES_REQUIRED")
    receipt = verify_provider_source_artifact(
        evidence,
        artifact_bytes=artifact_bytes,
        media_type=media_type,
    )
    text_view = (
        build_provider_evidence_text_view(artifact_bytes, media_type=media_type)
        if isinstance(media_type, str) and media_type.strip().lower() == "text/plain"
        else None
    )
    projection = project_provider_evidence_review(
        evidence,
        artifact_receipt=receipt,
        signature_result=signature_result,
        review=review,
    )
    signature_revision = (
        signature_result.trust_snapshot_revision
        if isinstance(signature_result, ProviderSourceSignatureResult)
        else None
    )
    return ProviderEvidenceViewerBundle(
        evidence=evidence,
        evidence_canonical_bytes=evidence.canonical_bytes(),
        artifact_bytes=artifact_bytes,
        artifact_receipt=receipt,
        text_view=text_view,
        signature_result=signature_result,
        review_projection=projection,
        source_uri=evidence.source_uri,
        provider_id=evidence.provider_id,
        service_id=evidence.service_id,
        product_scope=evidence.product_scope,
        account_plan_scope=evidence.account_plan_scope,
        region_scope=evidence.region_scope,
        effective_from=evidence.effective_from,
        effective_until=evidence.effective_until,
        publisher_id=evidence.publisher_id,
        signer_fingerprint=evidence.signer_fingerprint,
        evidence_trust_root_revision=evidence.trust_root_revision,
        signature_trust_snapshot_revision=signature_revision,
    )
