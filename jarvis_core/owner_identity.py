"""Public-key authentication primitives for the single local JARVIS owner.

This module never stores or generates private keys. Enrollment, OS-backed key
storage, challenge persistence/consumption and authenticated request context are
separate Core responsibilities.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


AUDIENCE = "jarvis-core-owner-auth-v1"
DOMAIN = "JARVIS_OWNER_AUTH_CHALLENGE"
MAX_CHALLENGE_TTL_SECONDS = 180


class OwnerIdentityError(ValueError):
    """Stable validation failure for owner identity cryptographic inputs."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


def _strict_b64(value: str, *, expected_length: int, field: str) -> bytes:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise OwnerIdentityError("OWNER_KEY_ENCODING_INVALID", f"{field} is invalid.")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise OwnerIdentityError("OWNER_KEY_ENCODING_INVALID", f"{field} is not strict Base64.") from exc
    if len(raw) != expected_length or base64.b64encode(raw).decode("ascii") != value:
        raise OwnerIdentityError("OWNER_KEY_LENGTH_INVALID", f"{field} has an invalid length or encoding.")
    return raw


def owner_key_fingerprint(public_key_b64: str) -> str:
    raw = _strict_b64(public_key_b64, expected_length=32, field="public_key_b64")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def canonical_owner_challenge(
    *, owner_id: str, challenge_id: str, nonce_b64: str,
    issued_at: str, expires_at: str,
) -> bytes:
    if not all(isinstance(v, str) and v.strip() for v in
               (owner_id, challenge_id, nonce_b64, issued_at, expires_at)):
        raise OwnerIdentityError("OWNER_CHALLENGE_INVALID", "All challenge fields are required.")
    _strict_b64(nonce_b64, expected_length=32, field="nonce_b64")
    payload = {
        "audience": AUDIENCE,
        "domain": DOMAIN,
        "owner_id": owner_id,
        "challenge_id": challenge_id,
        "nonce_b64": nonce_b64,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def create_owner_challenge(*, owner_id: str, now: str, ttl_seconds: int = 90) -> dict[str, str]:
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not 1 <= ttl_seconds <= MAX_CHALLENGE_TTL_SECONDS:
        raise OwnerIdentityError("OWNER_CHALLENGE_TTL_INVALID", "Challenge TTL must be between 1 and 180 seconds.")
    try:
        instant = datetime.fromisoformat(now.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise OwnerIdentityError("OWNER_CHALLENGE_TIME_INVALID", "Challenge time must be ISO-8601.") from exc
    if instant.tzinfo is None or instant.utcoffset() is None:
        raise OwnerIdentityError("OWNER_CHALLENGE_TIME_INVALID", "Challenge time must include a timezone.")
    expires = instant + timedelta(seconds=ttl_seconds)
    issued_at = instant.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    expires_at = expires.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    challenge_id = str(uuid.uuid4())
    nonce_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    payload = canonical_owner_challenge(
        owner_id=owner_id, challenge_id=challenge_id, nonce_b64=nonce_b64,
        issued_at=issued_at, expires_at=expires_at,
    )
    return {
        "challenge_id": challenge_id,
        "owner_id": owner_id,
        "nonce_b64": nonce_b64,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "payload_b64": base64.b64encode(payload).decode("ascii"),
        "challenge_json": payload.decode("utf-8"),
        "nonce_sha256": hashlib.sha256(base64.b64decode(nonce_b64)).hexdigest(),
    }


def verify_owner_signature(
    *, public_key_b64: str, payload_b64: str, signature_b64: str,
    expected_fingerprint: str | None = None,
) -> bool:
    public_key = _strict_b64(public_key_b64, expected_length=32, field="public_key_b64")
    if not isinstance(payload_b64, str) or not payload_b64 or len(payload_b64) > 8192:
        raise OwnerIdentityError("OWNER_KEY_ENCODING_INVALID", "payload_b64 is invalid.")
    try:
        payload = base64.b64decode(payload_b64, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise OwnerIdentityError("OWNER_KEY_ENCODING_INVALID", "payload_b64 is not strict Base64.") from exc
    if base64.b64encode(payload).decode("ascii") != payload_b64:
        raise OwnerIdentityError("OWNER_KEY_ENCODING_INVALID", "payload_b64 is not canonical Base64.")
    signature = _strict_b64(signature_b64, expected_length=64, field="signature_b64")
    fingerprint = "sha256:" + hashlib.sha256(public_key).hexdigest()
    if expected_fingerprint is not None and fingerprint != expected_fingerprint:
        raise OwnerIdentityError("OWNER_KEY_FINGERPRINT_MISMATCH", "Public key fingerprint does not match the enrolled identity.")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
    except InvalidSignature:
        return False
    return True
