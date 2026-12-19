"""Canonical provenance evidence validation helpers.

This module validates structure, canonicalization and digest bindings only.
It does NOT verify Ed25519 signatures or activate skills.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker, ValidationError


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "provenance-v0.1.schema.json").read_text(encoding="utf-8"))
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
