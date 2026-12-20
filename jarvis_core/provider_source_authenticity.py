"""Offline Ed25519 authenticity checks for provider evidence statements.

A successful result proves only that a key in the injected publisher trust
snapshot signed this exact structured statement. It does not prove that the
key belongs to a real provider, that claims are true, or that the source applies
to a particular account. Trust snapshots must be Core-owned.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .provider_handling_evidence import (
    ProviderEvidenceError,
    ProviderHandlingEvidence,
)


_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


class ProviderSourceSignatureError(ValueError):
    """Stable provider evidence signature validation error."""


@dataclass(frozen=True, slots=True)
class ProviderPublisherTrustRecord:
    publisher_id: str
    provider_id: str
    service_id: str
    product_scope: str
    account_plan_scope: str
    public_key_b64: str
    key_fingerprint: str
    trust_root_revision: int
    valid_from: str
    valid_until: str
    revoked: bool = False

    def __post_init__(self) -> None:
        for name in ("publisher_id", "provider_id", "service_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", value):
                raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_SCOPE")
        for name in ("product_scope", "account_plan_scope"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_SCOPE")
        if type(self.trust_root_revision) is not int or self.trust_root_revision < 1:
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_REVISION")
        if type(self.revoked) is not bool:
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_REVOCATION_STATE")
        try:
            raw = base64.b64decode(self.public_key_b64, validate=True)
        except (TypeError, ValueError):
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_PUBLIC_KEY") from None
        if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != self.public_key_b64:
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_PUBLIC_KEY")
        fingerprint = hashlib.sha256(raw).hexdigest()
        if not isinstance(self.key_fingerprint, str) or not _FINGERPRINT_RE.fullmatch(self.key_fingerprint):
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_KEY_FINGERPRINT")
        if fingerprint != self.key_fingerprint:
            raise ProviderSourceSignatureError("PUBLISHER_KEY_FINGERPRINT_MISMATCH")
        start = _parse_time(self.valid_from)
        end = _parse_time(self.valid_until)
        if end <= start:
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_INTERVAL")


@dataclass(frozen=True, slots=True)
class ProviderPublisherTrustSnapshot:
    revision: int
    records: tuple[ProviderPublisherTrustRecord, ...]

    def __post_init__(self) -> None:
        if type(self.revision) is not int or self.revision < 1:
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_SNAPSHOT")
        if not isinstance(self.records, tuple) or any(
            not isinstance(item, ProviderPublisherTrustRecord) for item in self.records
        ):
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_SNAPSHOT")
        keys = [(item.publisher_id, item.provider_id, item.service_id, item.key_fingerprint)
                for item in self.records]
        if len(keys) != len(set(keys)):
            raise ProviderSourceSignatureError("DUPLICATE_PUBLISHER_TRUST_RECORD")


@dataclass(frozen=True, slots=True)
class ProviderSourceSignatureResult:
    authenticated: bool
    status: str
    publisher_id: str
    key_fingerprint: str
    trust_snapshot_revision: int
    statement_sha256: str


def _parse_time(value: str) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_INTERVAL")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_INTERVAL") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ProviderSourceSignatureError("INVALID_PUBLISHER_TRUST_INTERVAL")
    return parsed.astimezone(timezone.utc)


def verify_provider_evidence_statement(
    evidence: ProviderHandlingEvidence,
    *,
    signature_b64: str,
    trust: ProviderPublisherTrustSnapshot,
    now: str,
) -> ProviderSourceSignatureResult:
    """Verify a detached signature against exact publisher/service/scope trust."""
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderSourceSignatureError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(trust, ProviderPublisherTrustSnapshot):
        raise ProviderSourceSignatureError("PUBLISHER_TRUST_SNAPSHOT_REQUIRED")
    if not isinstance(signature_b64, str) or not signature_b64 or len(signature_b64) > 256:
        raise ProviderSourceSignatureError("INVALID_EVIDENCE_SIGNATURE")
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, base64.binascii.Error):
        raise ProviderSourceSignatureError("INVALID_EVIDENCE_SIGNATURE") from None
    if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != signature_b64:
        raise ProviderSourceSignatureError("INVALID_EVIDENCE_SIGNATURE")
    instant = _parse_time(now)
    matches = [
        record for record in trust.records
        if record.publisher_id == evidence.publisher_id
        and record.provider_id == evidence.provider_id
        and record.service_id == evidence.service_id
        and record.product_scope == evidence.product_scope
        and record.account_plan_scope == evidence.account_plan_scope
        and record.key_fingerprint == evidence.signer_fingerprint
    ]
    if len(matches) != 1:
        return ProviderSourceSignatureResult(
            False, "untrusted_signer_or_scope", evidence.publisher_id,
            evidence.signer_fingerprint or "", trust.revision,
            hashlib.sha256(evidence.canonical_bytes()).hexdigest(),
        )
    record = matches[0]
    if record.revoked:
        status = "revoked"
    elif record.trust_root_revision > trust.revision:
        status = "trust_snapshot_stale"
    elif evidence.trust_root_revision != record.trust_root_revision:
        status = "trust_root_revision_mismatch"
    elif instant < _parse_time(record.valid_from) or instant >= _parse_time(record.valid_until):
        status = "publisher_key_expired"
    else:
        status = "signature_invalid"
        try:
            raw_key = base64.b64decode(record.public_key_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(raw_key).verify(
                signature, evidence.canonical_bytes(),
            )
            status = "signature_authenticated"
        except InvalidSignature:
            pass
        except (TypeError, ValueError):
            raise ProviderSourceSignatureError("INVALID_PUBLISHER_PUBLIC_KEY") from None
    return ProviderSourceSignatureResult(
        status == "signature_authenticated",
        status,
        evidence.publisher_id,
        record.key_fingerprint,
        trust.revision,
        hashlib.sha256(evidence.canonical_bytes()).hexdigest(),
    )
