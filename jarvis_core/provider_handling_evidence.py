"""Offline provider data-handling evidence records and Core trust snapshots.

This module does not fetch sources, verify provider signatures, interpret legal
claims, or perform human review. Evidence is untrusted unless its exact digest
is present in a Core-owned trust snapshot.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import re
from urllib.parse import urlsplit


_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ProviderEvidenceError(ValueError):
    """Stable provider evidence validation error."""


class ProviderHandlingDimension(StrEnum):
    RETENTION = "retention"
    TRAINING_USE = "training_use"
    PROCESSING_REGION = "processing_region"
    SUBPROCESSORS = "subprocessors"
    DATA_CATEGORIES = "data_categories"
    SECURITY_CONTROLS = "security_controls"
    INCIDENT_NOTIFICATION = "incident_notification"


class ProviderEvidenceStatus(StrEnum):
    VERIFIED = "verified"
    CONTRADICTED = "contradicted"
    UNKNOWN = "unknown"
    EXPIRED = "expired"
    CONFLICTED = "conflicted"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class ProviderHandlingClaim:
    """A bounded claim excerpt and source locator; it carries no trust status."""

    dimension: ProviderHandlingDimension
    statement: str
    source_locator: str

    def __post_init__(self) -> None:
        if not isinstance(self.dimension, ProviderHandlingDimension):
            raise ProviderEvidenceError("INVALID_EVIDENCE_DIMENSION")
        if not isinstance(self.statement, str) or not self.statement.strip() or len(self.statement) > 2000:
            raise ProviderEvidenceError("INVALID_EVIDENCE_STATEMENT")
        if not isinstance(self.source_locator, str) or not self.source_locator.strip() or len(self.source_locator) > 512:
            raise ProviderEvidenceError("INVALID_EVIDENCE_SOURCE_LOCATOR")


def _validate_source_uri(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ProviderEvidenceError("INVALID_EVIDENCE_SOURCE_URI")
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in value):
        raise ProviderEvidenceError("INVALID_EVIDENCE_SOURCE_URI")
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.port not in (None, 443)
        ):
            raise ProviderEvidenceError("INVALID_EVIDENCE_SOURCE_URI")
        host = parsed.hostname.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise ProviderEvidenceError("INVALID_EVIDENCE_SOURCE_URI") from None
    if not host or host.endswith(".") or "%" in host:
        raise ProviderEvidenceError("INVALID_EVIDENCE_SOURCE_URI")
    return value


def _parse_utc(value: str, code: str) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise ProviderEvidenceError(code)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ProviderEvidenceError(code) from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ProviderEvidenceError(code)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class ProviderHandlingEvidence:
    """Immutable source-and-scope record; not verified by construction."""

    evidence_id: str
    evidence_revision: int
    provider_id: str
    service_id: str
    product_scope: str
    account_plan_scope: str
    region_scope: str
    effective_from: str
    effective_until: str
    source_uri: str
    source_sha256: str
    media_type: str
    publisher_id: str
    signer_fingerprint: str | None
    verifier_version: str
    trust_root_revision: int
    claims: tuple[ProviderHandlingClaim, ...]

    def __post_init__(self) -> None:
        for field_name in ("evidence_id", "provider_id", "service_id", "verifier_version"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not _ID_RE.fullmatch(value):
                raise ProviderEvidenceError("INVALID_EVIDENCE_IDENTIFIER")
        if type(self.evidence_revision) is not int or self.evidence_revision < 1:
            raise ProviderEvidenceError("INVALID_EVIDENCE_REVISION")
        if type(self.trust_root_revision) is not int or self.trust_root_revision < 1:
            raise ProviderEvidenceError("INVALID_TRUST_ROOT_REVISION")
        for field_name in ("product_scope", "account_plan_scope", "region_scope", "publisher_id"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ProviderEvidenceError("INVALID_EVIDENCE_SCOPE")
        if not isinstance(self.media_type, str) or not re.fullmatch(
            r"[a-z0-9.+-]+/[a-z0-9.+-]+", self.media_type.lower()
        ):
            raise ProviderEvidenceError("INVALID_EVIDENCE_MEDIA_TYPE")
        if not isinstance(self.source_sha256, str) or not _SHA256_RE.fullmatch(
            self.source_sha256
        ):
            raise ProviderEvidenceError("INVALID_EVIDENCE_SOURCE_DIGEST")
        if self.signer_fingerprint is not None and (
            not isinstance(self.signer_fingerprint, str)
            or not _SHA256_RE.fullmatch(self.signer_fingerprint)
        ):
            raise ProviderEvidenceError("INVALID_EVIDENCE_SIGNER_FINGERPRINT")
        object.__setattr__(self, "source_uri", _validate_source_uri(self.source_uri))
        start = _parse_utc(self.effective_from, "INVALID_EVIDENCE_VALIDITY")
        end = _parse_utc(self.effective_until, "INVALID_EVIDENCE_VALIDITY")
        if end <= start:
            raise ProviderEvidenceError("INVALID_EVIDENCE_VALIDITY")
        if not isinstance(self.claims, tuple) or not self.claims:
            raise ProviderEvidenceError("EVIDENCE_CLAIMS_REQUIRED")
        if any(not isinstance(item, ProviderHandlingClaim) for item in self.claims):
            raise ProviderEvidenceError("INVALID_EVIDENCE_CLAIMS")
        dimensions = [item.dimension for item in self.claims]
        if len(set(dimensions)) != len(dimensions):
            raise ProviderEvidenceError("DUPLICATE_EVIDENCE_DIMENSION")

    def canonical_bytes(self) -> bytes:
        value = {
            "version": 1,
            "evidence_id": self.evidence_id,
            "evidence_revision": self.evidence_revision,
            "provider_id": self.provider_id,
            "service_id": self.service_id,
            "product_scope": self.product_scope,
            "account_plan_scope": self.account_plan_scope,
            "region_scope": self.region_scope,
            "effective_from": self.effective_from,
            "effective_until": self.effective_until,
            "source_uri": self.source_uri,
            "source_sha256": self.source_sha256,
            "media_type": self.media_type.lower(),
            "publisher_id": self.publisher_id,
            "signer_fingerprint": self.signer_fingerprint,
            "verifier_version": self.verifier_version,
            "trust_root_revision": self.trust_root_revision,
            "claims": [
                {
                    "dimension": claim.dimension.value,
                    "statement": claim.statement,
                    "source_locator": claim.source_locator,
                }
                for claim in self.claims
            ],
        }
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")

    @property
    def evidence_sha256(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class ProviderEvidenceTrustSnapshot:
    """Core-injected immutable review result for exact evidence digests."""

    revision: int
    verified_digests: frozenset[str]
    contradicted_digests: frozenset[str] = frozenset()
    conflicted_digests: frozenset[str] = frozenset()
    revoked_digests: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if type(self.revision) is not int or self.revision < 1:
            raise ProviderEvidenceError("INVALID_EVIDENCE_TRUST_REVISION")
        groups = (
            self.verified_digests,
            self.contradicted_digests,
            self.conflicted_digests,
            self.revoked_digests,
        )
        if any(not isinstance(group, frozenset) for group in groups):
            raise ProviderEvidenceError("INVALID_EVIDENCE_TRUST_SNAPSHOT")
        flattened = []
        for group in groups:
            if any(not isinstance(item, str) or not _SHA256_RE.fullmatch(item) for item in group):
                raise ProviderEvidenceError("INVALID_EVIDENCE_TRUST_DIGEST")
            flattened.extend(group)
        if len(set(flattened)) != len(flattened):
            raise ProviderEvidenceError("CONFLICTING_EVIDENCE_TRUST_STATES")


def provider_evidence_status(
    evidence: ProviderHandlingEvidence,
    trust: ProviderEvidenceTrustSnapshot,
    *,
    now: str,
) -> ProviderEvidenceStatus:
    """Resolve status from exact Core trust membership and the evidence interval."""
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderEvidenceError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(trust, ProviderEvidenceTrustSnapshot):
        raise ProviderEvidenceError("EVIDENCE_TRUST_SNAPSHOT_REQUIRED")
    digest = evidence.evidence_sha256
    if digest in trust.revoked_digests:
        return ProviderEvidenceStatus.REVOKED
    if digest in trust.contradicted_digests:
        return ProviderEvidenceStatus.CONTRADICTED
    if digest in trust.conflicted_digests:
        return ProviderEvidenceStatus.CONFLICTED
    if digest not in trust.verified_digests:
        return ProviderEvidenceStatus.UNKNOWN
    instant = _parse_utc(now, "INVALID_EVIDENCE_CHECK_TIME")
    start = _parse_utc(evidence.effective_from, "INVALID_EVIDENCE_VALIDITY")
    end = _parse_utc(evidence.effective_until, "INVALID_EVIDENCE_VALIDITY")
    if instant < start or instant >= end:
        return ProviderEvidenceStatus.EXPIRED
    return ProviderEvidenceStatus.VERIFIED


def provider_claim_status(
    evidence: ProviderHandlingEvidence,
    dimension: ProviderHandlingDimension,
    trust: ProviderEvidenceTrustSnapshot,
    *,
    now: str,
) -> ProviderEvidenceStatus:
    """A dimension is UNKNOWN when no claim exists, even if other claims verify."""
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderEvidenceError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(dimension, ProviderHandlingDimension):
        raise ProviderEvidenceError("INVALID_EVIDENCE_DIMENSION")
    if not any(claim.dimension is dimension for claim in evidence.claims):
        return ProviderEvidenceStatus.UNKNOWN
    return provider_evidence_status(evidence, trust, now=now)
