"""Canonical provenance evidence and Ed25519 signature validation helpers.

This module verifies signed release statements against a supplied trust root.
It does not acquire or inspect artifacts, persist provenance, or activate skills.
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from importlib.resources import files as package_files
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker, ValidationError


SCHEMA = json.loads(package_files("jarvis_core").joinpath("schemas", "provenance-v0.1.schema.json").read_text(encoding="utf-8"))
_FORMAT_CHECKER = FormatChecker()


class ProvenanceValidationError(ValueError):
    """Stable error for malformed or mismatched provenance evidence."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


def canonical_json(value: Any) -> str:
    """Return the single canonical JSON representation used for digests/signing."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ProvenanceValidationError("PROVENANCE_JSON_INVALID", str(exc)) from exc


def sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _validate_schema(definition: str, value: Mapping[str, Any]) -> None:
    validator = Draft202012Validator(
        {"$schema": SCHEMA["$schema"], "$defs": SCHEMA["$defs"],
         "$ref": f"#/$defs/{definition}"},
        format_checker=_FORMAT_CHECKER,
    )
    errors = sorted(validator.iter_errors(value), key=lambda item: list(item.path))
    if errors:
        raise ProvenanceValidationError(
            "PROVENANCE_SCHEMA_INVALID", f"{definition}: {errors[0].message}"
        )


def decode_base64(value: str, *, expected_length: int, code: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ProvenanceValidationError(code, "Value is not canonical Base64.") from exc
    if len(decoded) != expected_length or base64.b64encode(decoded).decode("ascii") != value:
        raise ProvenanceValidationError(code, "Decoded byte length or Base64 encoding is invalid.")
    return decoded


def validate_trust_root(root: Mapping[str, Any]) -> bytes:
    """Validate a public trust root and return its raw Ed25519 public key bytes."""
    _validate_schema("TrustRoot", root)
    public_key = decode_base64(root["public_key_b64"], expected_length=32,
                               code="TRUST_ROOT_PUBLIC_KEY_INVALID")
    if sha256_digest(public_key) != root["key_fingerprint"]:
        raise ProvenanceValidationError(
            "TRUST_ROOT_FINGERPRINT_MISMATCH", "Public key fingerprint does not match its bytes."
        )
    return public_key


def signed_statement_bytes(statement: Mapping[str, Any]) -> bytes:
    """Canonical bytes that a publisher must sign; no alternate JSON encoding is accepted."""
    _validate_schema("SignedReleaseStatement", statement)
    return canonical_json(statement).encode("utf-8")


def validate_verification_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Validate evidence shape and internal bindings; deliberately does not verify signature."""
    _validate_schema("VerificationRecord", record)
    statement = record["signed_statement"]
    signature = decode_base64(record["signature_b64"], expected_length=64,
                              code="PROVENANCE_SIGNATURE_INVALID")
    del signature  # Signature bytes are structurally checked; cryptographic verification is separate.
    expected_evidence_digest = sha256_digest(
        canonical_json({key: value for key, value in record.items() if key != "evidence_digest"})
        .encode("utf-8")
    )
    if expected_evidence_digest != record["evidence_digest"]:
        raise ProvenanceValidationError(
            "PROVENANCE_EVIDENCE_DIGEST_MISMATCH", "Evidence digest does not match canonical record."
        )
    return {
        "signed_statement_bytes": signed_statement_bytes(statement),
        "manifest_digest": statement["manifest_digest"],
        "artifact_digest": statement["artifact_digest"],
        "publisher_id": statement["publisher_id"],
        "key_fingerprint": statement["key_fingerprint"],
    }


def verify_release_signature(
    trust_root: Mapping[str, Any],
    statement: Mapping[str, Any],
    signature_b64: str,
    *,
    now: datetime | None = None,
) -> None:
    """Cryptographically verify an Ed25519 release statement against an active trust root.

    This verifies publisher signature and key validity only. It does not download,
    hash, inspect or sandbox the artifact, and it does not activate a skill.
    """
    public_key_bytes = validate_trust_root(trust_root)
    if trust_root.get("status") != "trusted":
        raise ProvenanceValidationError("TRUST_ROOT_NOT_ACTIVE", "Trust root is revoked or inactive.")
    if (statement.get("publisher_id") != trust_root["publisher_id"]
            or statement.get("key_fingerprint") != trust_root["key_fingerprint"]):
        raise ProvenanceValidationError(
            "PROVENANCE_SIGNER_MISMATCH", "Signed publisher/key identity does not match trust root."
        )
    if now is None:
        raise ProvenanceValidationError(
            "PROVENANCE_TRUSTED_TIME_REQUIRED",
            "Trust-root validity requires an explicit Core-owned timestamp.",
        )
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ProvenanceValidationError(
            "PROVENANCE_TIME_INVALID",
            "Verification time must be a timezone-aware datetime.",
        )
    current = now
    if current.tzinfo is None or current.utcoffset() is None:
        raise ProvenanceValidationError("PROVENANCE_TIME_INVALID", "Verification time must be timezone-aware.")
    try:
        valid_from = datetime.fromisoformat(trust_root["valid_from"].replace("Z", "+00:00"))
        valid_until_value = trust_root.get("valid_until")
        valid_until = (datetime.fromisoformat(valid_until_value.replace("Z", "+00:00"))
                       if valid_until_value else None)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ProvenanceValidationError("TRUST_ROOT_TIME_INVALID", "Trust root validity interval is invalid.") from exc
    if valid_from.tzinfo is None or valid_from.utcoffset() is None:
        raise ProvenanceValidationError("TRUST_ROOT_TIME_INVALID", "Trust root valid_from must include timezone.")
    if valid_until is not None and (valid_until.tzinfo is None or valid_until.utcoffset() is None):
        raise ProvenanceValidationError("TRUST_ROOT_TIME_INVALID", "Trust root valid_until must include timezone.")
    if current.astimezone(timezone.utc) < valid_from.astimezone(timezone.utc):
        raise ProvenanceValidationError("TRUST_ROOT_NOT_YET_VALID", "Trust root is not yet valid.")
    if valid_until is not None and current.astimezone(timezone.utc) >= valid_until.astimezone(timezone.utc):
        raise ProvenanceValidationError("TRUST_ROOT_EXPIRED", "Trust root validity has expired.")
    statement_bytes = signed_statement_bytes(statement)
    signature = decode_base64(signature_b64, expected_length=64,
                              code="PROVENANCE_SIGNATURE_INVALID")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ProvenanceValidationError(
            "PROVENANCE_CRYPTO_UNAVAILABLE", "The cryptography package is required for Ed25519 verification."
        ) from exc
    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(signature, statement_bytes)
    except InvalidSignature as exc:
        raise ProvenanceValidationError(
            "PROVENANCE_SIGNATURE_INVALID", "Ed25519 signature does not verify for this release statement."
        ) from exc
    except ValueError as exc:
        raise ProvenanceValidationError("TRUST_ROOT_PUBLIC_KEY_INVALID", "Invalid Ed25519 public key.") from exc
