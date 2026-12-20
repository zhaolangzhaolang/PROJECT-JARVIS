"""Domain-separated evidence signing primitives.

The included signer is TEST-ONLY and creates an ephemeral Ed25519 key in memory.
It is not a production key-custody provider and exposes no private-key export API.
"""
from __future__ import annotations

import base64
import re
from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from jarvis_core.provenance import canonical_json, sha256_digest


SCHEMA_VERSION = "0.1"
SIGNATURE_ALGORITHM = "ed25519"
_DOMAIN_RE = re.compile(r"^JARVIS_EVIDENCE_[A-Z0-9_]{1,80}$")


class EvidenceSigningError(ValueError):
    """Stable failure for malformed or unverifiable evidence signatures."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


@runtime_checkable
class EvidenceSigningProvider(Protocol):
    """Core-injected signing capability; implementations must not expose private bytes."""

    @property
    def key_id(self) -> str: ...

    @property
    def key_fingerprint(self) -> str: ...

    @property
    def public_key_b64(self) -> str: ...

    def sign(self, domain: str, message: bytes) -> dict[str, str]: ...


def _validate_domain(domain: str) -> None:
    if not isinstance(domain, str) or not _DOMAIN_RE.fullmatch(domain):
        raise EvidenceSigningError("EVIDENCE_DOMAIN_INVALID", "A namespaced evidence domain is required.")


def _strict_b64(value: str, *, length: int | None, code: str, allow_empty: bool = False) -> bytes:
    if not isinstance(value, str) or (not value and not allow_empty):
        raise EvidenceSigningError(code, "Base64 value is required.")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise EvidenceSigningError(code, "Base64 value is malformed.") from exc
    if (length is not None and len(raw) != length) or base64.b64encode(raw).decode("ascii") != value:
        raise EvidenceSigningError(code, "Base64 value is non-canonical or has an invalid length.")
    return raw


def _signing_bytes(envelope: dict[str, str]) -> bytes:
    unsigned = {key: value for key, value in envelope.items() if key != "signature_b64"}
    return canonical_json(unsigned).encode("utf-8")


class EvidenceSigningService:
    """Small Core composition seam for an explicitly injected signing provider.

    No provider is selected by default. Production callers must inject an approved
    provider; the ephemeral test signer is never constructed automatically.
    """

    def __init__(self, provider: EvidenceSigningProvider | None = None):
        self._provider = provider

    @property
    def available(self) -> bool:
        return self._provider is not None

    def sign(self, domain: str, message: bytes) -> dict[str, str]:
        if self._provider is None:
            raise EvidenceSigningError(
                "EVIDENCE_SIGNING_UNAVAILABLE",
                "No evidence signing provider has been explicitly configured.",
            )
        _validate_domain(domain)
        if not isinstance(message, bytes):
            raise EvidenceSigningError("EVIDENCE_MESSAGE_INVALID", "message must be bytes.")
        return self._provider.sign(domain, message)


class EphemeralEd25519TestSigner:
    """TEST ONLY: an ephemeral key generated in process memory for isolated tests."""

    __test__ = False

    def __init__(self, *, key_id: str = "test-evidence-key"):
        if not isinstance(key_id, str) or not key_id.strip():
            raise EvidenceSigningError("EVIDENCE_KEY_ID_INVALID", "key_id is required.")
        self._key_id = key_id
        self._private_key = Ed25519PrivateKey.generate()
        raw_public = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._public_key_b64 = base64.b64encode(raw_public).decode("ascii")
        self._fingerprint = sha256_digest(raw_public)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def key_fingerprint(self) -> str:
        return self._fingerprint

    @property
    def public_key_b64(self) -> str:
        return self._public_key_b64

    def sign(self, domain: str, message: bytes) -> dict[str, str]:
        _validate_domain(domain)
        if not isinstance(message, bytes):
            raise EvidenceSigningError("EVIDENCE_MESSAGE_INVALID", "message must be bytes.")
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "domain": domain,
            "algorithm": SIGNATURE_ALGORITHM,
            "key_id": self.key_id,
            "key_fingerprint": self.key_fingerprint,
            "message_b64": base64.b64encode(message).decode("ascii"),
        }
        signature = self._private_key.sign(_signing_bytes(envelope))
        envelope["signature_b64"] = base64.b64encode(signature).decode("ascii")
        return envelope


def verify_evidence_signature(
    envelope: dict[str, str],
    *,
    trusted_public_key_b64: str,
    expected_domain: str,
    expected_key_id: str,
) -> bytes:
    """Verify an envelope against an independently supplied public key and return its message."""
    _validate_domain(expected_domain)
    required = {
        "schema_version", "domain", "algorithm", "key_id",
        "key_fingerprint", "message_b64", "signature_b64",
    }
    if not isinstance(envelope, dict) or set(envelope) != required:
        raise EvidenceSigningError("EVIDENCE_ENVELOPE_INVALID", "Envelope fields are missing or unexpected.")
    if envelope["schema_version"] != SCHEMA_VERSION:
        raise EvidenceSigningError("EVIDENCE_SCHEMA_UNSUPPORTED", "Unsupported evidence signature schema.")
    if envelope["domain"] != expected_domain:
        raise EvidenceSigningError("EVIDENCE_DOMAIN_MISMATCH", "Signature domain does not match.")
    if envelope["algorithm"] != SIGNATURE_ALGORITHM:
        raise EvidenceSigningError("EVIDENCE_ALGORITHM_UNSUPPORTED", "Unsupported signature algorithm.")
    if envelope["key_id"] != expected_key_id:
        raise EvidenceSigningError("EVIDENCE_KEY_ID_MISMATCH", "Signing key identity does not match.")
    public_raw = _strict_b64(trusted_public_key_b64, length=32, code="EVIDENCE_PUBLIC_KEY_INVALID")
    if sha256_digest(public_raw) != envelope["key_fingerprint"]:
        raise EvidenceSigningError("EVIDENCE_KEY_FINGERPRINT_MISMATCH", "Public key fingerprint does not match.")
    message = _strict_b64(envelope["message_b64"], length=None, code="EVIDENCE_MESSAGE_INVALID", allow_empty=True)
    signature = _strict_b64(envelope["signature_b64"], length=64, code="EVIDENCE_SIGNATURE_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, _signing_bytes(envelope))
    except InvalidSignature as exc:
        raise EvidenceSigningError("EVIDENCE_SIGNATURE_INVALID", "Ed25519 signature verification failed.") from exc
    except (ValueError, TypeError) as exc:
        raise EvidenceSigningError("EVIDENCE_ENVELOPE_INVALID", "Envelope cannot be canonicalized.") from exc
    return message
