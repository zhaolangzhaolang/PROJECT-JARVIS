"""Core-only short-lived owner principal and authentication service.

Principal objects are in-memory authorization context. They are never persisted,
serialized to models, or sent to skills/workers.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from jarvis_core.owner_identity import OwnerIdentityError


PRINCIPAL_TTL_SECONDS = 300
_PRINCIPAL_SEAL = object()


class OwnerAuthorizationError(PermissionError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    owner_id: str
    session_id: str
    authenticated_at: str
    expires_at: str
    identity_revision: str
    key_fingerprint: str
    _seal: object = field(repr=False, compare=False)

    def is_active(self, *, now: str) -> bool:
        try:
            current = datetime.fromisoformat(now.replace("Z", "+00:00"))
            expiry = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            return False
        if current.tzinfo is None or current.utcoffset() is None:
            return False
        if expiry.tzinfo is None or expiry.utcoffset() is None:
            return False
        return current.astimezone(timezone.utc) < expiry.astimezone(timezone.utc)


class OwnerAuthenticationService:
    """Thin Core boundary around repository challenge transactions."""

    def __init__(self, repository: Any):
        self._repository = repository

    def issue_challenge(
        self, *, owner_id: str, now: str, audit: Mapping[str, Any],
        ttl_seconds: int = 90,
    ) -> dict[str, str]:
        return self._repository.issue_owner_auth_challenge(
            owner_id=owner_id, now=now, audit=audit, ttl_seconds=ttl_seconds,
        )

    def authenticate(
        self, *, challenge_id: str, signature_b64: str, now: str,
        audit: Mapping[str, Any],
    ) -> AuthenticatedPrincipal:
        result = self._repository.redeem_owner_auth_challenge(
            challenge_id=challenge_id,
            signature_b64=signature_b64,
            now=now,
            audit=audit,
        )
        if not result["authenticated"]:
            raise OwnerAuthorizationError(
                f"OWNER_AUTH_{result['outcome'].upper()}",
                "Owner authentication did not succeed.",
            )
        try:
            instant = datetime.fromisoformat(now.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as exc:
            raise OwnerAuthorizationError("OWNER_AUTH_TIME_INVALID",
                                          "Authentication time must be ISO-8601.") from exc
        if instant.tzinfo is None or instant.utcoffset() is None:
            raise OwnerAuthorizationError("OWNER_AUTH_TIME_INVALID",
                                          "Authentication time must include a timezone.")
        authenticated_at = instant.astimezone(timezone.utc)
        expires_at = authenticated_at + timedelta(seconds=PRINCIPAL_TTL_SECONDS)
        return AuthenticatedPrincipal(
            owner_id=result["owner_id"],
            session_id=secrets.token_urlsafe(24),
            authenticated_at=authenticated_at.isoformat().replace("+00:00", "Z"),
            expires_at=expires_at.isoformat().replace("+00:00", "Z"),
            identity_revision=result["key_fingerprint"],
            key_fingerprint=result["key_fingerprint"],
            _seal=_PRINCIPAL_SEAL,
        )


    def require_current_owner(self, principal: AuthenticatedPrincipal, *, now: str) -> None:
        """Revalidate owner status and key fingerprint against the live repository.

        Transactional mutations must repeat this check inside their own
        BEGIN IMMEDIATE transaction to close check/use races.
        """
        owner_id = getattr(principal, "owner_id", None)
        try:
            row = self._repository.conn.execute(
                "SELECT key_fingerprint,status FROM core_owner_identities WHERE owner_id=?",
                (owner_id,),
            ).fetchone()
        except Exception as exc:
            raise OwnerAuthorizationError(
                "OWNER_IDENTITY_STATUS_UNAVAILABLE",
                "Current owner identity status could not be verified.",
            ) from exc
        if row is None or row["status"] != "active":
            raise OwnerAuthorizationError(
                "OWNER_IDENTITY_NOT_ACTIVE",
                "The enrolled owner identity is not active.",
            )
        if (row["key_fingerprint"] != getattr(principal, "key_fingerprint", None)
                or row["key_fingerprint"] != getattr(principal, "identity_revision", None)):
            raise OwnerAuthorizationError(
                "OWNER_IDENTITY_REVISION_MISMATCH",
                "Authenticated owner key is no longer current.",
            )
        require_active_owner(
            principal, owner_id=owner_id, now=now,
            current_identity_revision=row["key_fingerprint"],
        )


def require_active_owner(
    principal: Any, *, owner_id: str, now: str,
    current_identity_revision: str,
) -> None:
    if (not isinstance(principal, AuthenticatedPrincipal)
            or principal._seal is not _PRINCIPAL_SEAL):
        raise OwnerAuthorizationError("OWNER_PRINCIPAL_REQUIRED",
                                      "A Core-authenticated owner principal is required.")
    if principal.owner_id != owner_id:
        raise OwnerAuthorizationError("OWNER_PRINCIPAL_MISMATCH",
                                      "Authenticated owner does not match the requested owner.")
    if not principal.is_active(now=now):
        raise OwnerAuthorizationError("OWNER_PRINCIPAL_EXPIRED",
                                      "Owner authentication has expired.")
    if (not isinstance(current_identity_revision, str)
            or not current_identity_revision
            or principal.identity_revision != current_identity_revision):
        raise OwnerAuthorizationError("OWNER_IDENTITY_REVISION_MISMATCH",
                                      "Authenticated owner key is no longer current.")
