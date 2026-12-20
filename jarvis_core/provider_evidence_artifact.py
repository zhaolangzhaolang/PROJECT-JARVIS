"""Offline exact-byte integrity checks for imported provider source artifacts.

This module accepts caller-supplied bytes only. It does not fetch URLs, parse
HTML/PDF, establish publisher identity, verify signatures, or review claims.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from .provider_handling_evidence import ProviderHandlingEvidence


MAX_PROVIDER_SOURCE_ARTIFACT_BYTES = 5 * 1024 * 1024


class ProviderArtifactIntegrityError(ValueError):
    """Stable source artifact integrity validation failure."""


@dataclass(frozen=True, slots=True)
class ProviderArtifactIntegrityReceipt:
    evidence_id: str
    evidence_revision: int
    evidence_sha256: str
    artifact_sha256: str
    artifact_size_bytes: int
    media_type: str
    integrity_status: str


def verify_provider_source_artifact(
    evidence: ProviderHandlingEvidence,
    *,
    artifact_bytes: bytes,
    media_type: str,
    max_bytes: int = MAX_PROVIDER_SOURCE_ARTIFACT_BYTES,
) -> ProviderArtifactIntegrityReceipt:
    """Verify exact imported bytes against evidence metadata, without parsing."""
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderArtifactIntegrityError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(artifact_bytes, bytes):
        raise ProviderArtifactIntegrityError("SOURCE_ARTIFACT_BYTES_REQUIRED")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_PROVIDER_SOURCE_ARTIFACT_BYTES:
        raise ProviderArtifactIntegrityError("SOURCE_ARTIFACT_LIMIT_INVALID")
    if not artifact_bytes or len(artifact_bytes) > max_bytes:
        raise ProviderArtifactIntegrityError("SOURCE_ARTIFACT_SIZE_INVALID")
    if not isinstance(media_type, str) or media_type.lower() != evidence.media_type.lower():
        raise ProviderArtifactIntegrityError("SOURCE_ARTIFACT_MEDIA_TYPE_MISMATCH")
    digest = hashlib.sha256(artifact_bytes).hexdigest()
    if digest != evidence.source_sha256:
        raise ProviderArtifactIntegrityError("SOURCE_ARTIFACT_DIGEST_MISMATCH")
    return ProviderArtifactIntegrityReceipt(
        evidence_id=evidence.evidence_id,
        evidence_revision=evidence.evidence_revision,
        evidence_sha256=evidence.evidence_sha256,
        artifact_sha256=digest,
        artifact_size_bytes=len(artifact_bytes),
        media_type=media_type.lower(),
        integrity_status="exact_bytes_match",
    )
