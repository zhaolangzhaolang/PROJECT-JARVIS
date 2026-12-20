"""Core-only, one-shot authorization boundary for future provider credentials.

This module issues scoped metadata permits only. It never stores, resolves,
returns, logs, or transmits credential material and is not a secret vault.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import re
import secrets
from threading import RLock

from .provider_routing import ModelProvider


_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class CredentialBoundaryError(RuntimeError):
    """Stable, non-sensitive credential authorization failure."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class CredentialPurpose(StrEnum):
    PROVIDER_INFERENCE = "provider_inference"


@dataclass(frozen=True, slots=True)
class CredentialAccessPermit:
    """One-shot, narrowly scoped ticket; never pass this object to a provider adapter."""

    permit_id: str
    request_id: str
    provider_id: str
    credential_ref: str
    provider_config_revision: int
    purpose: CredentialPurpose
    expires_at: str
    binding_revision: int = 0


@dataclass(frozen=True, slots=True)
class CredentialAccessReceipt:
    """Non-secret evidence that a Core-side permit was consumed."""

    permit_id: str
    request_id: str
    provider_id: str
    provider_config_revision: int
    purpose: CredentialPurpose
    consumed_at: str
    binding_revision: int = 0


def _timestamp(value: str, field: str) -> datetime:
    if not isinstance(value, str):
        raise CredentialBoundaryError("CREDENTIAL_TIMESTAMP_INVALID")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise CredentialBoundaryError("CREDENTIAL_TIMESTAMP_INVALID") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CredentialBoundaryError("CREDENTIAL_TIMESTAMP_TIMEZONE_REQUIRED")
    return parsed.astimezone(timezone.utc)


class CredentialAccessBroker:
    """Issue and consume bounded, one-shot permits without handling secrets."""

    def __init__(self, *, max_outstanding: int = 1024, max_ttl_seconds: int = 900):
        if type(max_outstanding) is not int or not 1 <= max_outstanding <= 65536:
            raise ValueError("max_outstanding must be between 1 and 65536")
        if type(max_ttl_seconds) is not int or not 1 <= max_ttl_seconds <= 900:
            raise ValueError("max_ttl_seconds must be between 1 and 900")
        self._max_outstanding = max_outstanding
        self._max_ttl_seconds = max_ttl_seconds
        self._lock = RLock()
        self._issued: dict[str, CredentialAccessPermit] = {}

    def issue(
        self, provider: ModelProvider, *, request_id: str, purpose: CredentialPurpose,
        now: str, expires_at: str, binding_revision: int = 0,
    ) -> CredentialAccessPermit:
        if not isinstance(provider, ModelProvider) or not provider.enabled:
            raise CredentialBoundaryError("CREDENTIAL_PROVIDER_NOT_ELIGIBLE")
        if provider.credential_ref is None:
            raise CredentialBoundaryError("CREDENTIAL_REFERENCE_UNAVAILABLE")
        if not isinstance(request_id, str) or not _ID_RE.fullmatch(request_id):
            raise CredentialBoundaryError("CREDENTIAL_REQUEST_ID_INVALID")
        if type(binding_revision) is not int or binding_revision < 0:
            raise CredentialBoundaryError("CREDENTIAL_BINDING_REVISION_INVALID")
        if purpose is not CredentialPurpose.PROVIDER_INFERENCE:
            raise CredentialBoundaryError("CREDENTIAL_PURPOSE_NOT_ALLOWED")
        current = _timestamp(now, "now")
        expiry = _timestamp(expires_at, "expires_at")
        ttl = (expiry - current).total_seconds()
        if ttl <= 0 or ttl > self._max_ttl_seconds:
            raise CredentialBoundaryError("CREDENTIAL_PERMIT_TTL_INVALID")
        permit = CredentialAccessPermit(
            permit_id=secrets.token_urlsafe(24),
            request_id=request_id,
            provider_id=provider.provider_id,
            credential_ref=provider.credential_ref,
            provider_config_revision=provider.config_revision,
            purpose=purpose,
            expires_at=expiry.isoformat(),
            binding_revision=binding_revision,
        )
        with self._lock:
            # Expired outstanding permits cannot be used and are safe to discard.
            self._issued = {
                key: value for key, value in self._issued.items()
                if _timestamp(value.expires_at, "expires_at") > current
            }
            if len(self._issued) >= self._max_outstanding:
                raise CredentialBoundaryError("CREDENTIAL_PERMIT_CAPACITY_EXHAUSTED")
            self._issued[permit.permit_id] = permit
        return permit

    def consume(
        self, permit: CredentialAccessPermit, *, provider: ModelProvider,
        request_id: str, now: str,
    ) -> CredentialAccessReceipt:
        if not isinstance(permit, CredentialAccessPermit) or not isinstance(provider, ModelProvider):
            raise CredentialBoundaryError("CREDENTIAL_PERMIT_INVALID")
        current = _timestamp(now, "now")
        with self._lock:
            stored = self._issued.get(permit.permit_id)
            if stored is None or stored != permit:
                raise CredentialBoundaryError("CREDENTIAL_PERMIT_UNKNOWN_OR_REPLAYED")
            if (
                permit.provider_id != provider.provider_id
                or permit.credential_ref != provider.credential_ref
                or permit.provider_config_revision != provider.config_revision
                or permit.request_id != request_id
                or permit.purpose is not CredentialPurpose.PROVIDER_INFERENCE
                or not provider.enabled
            ):
                raise CredentialBoundaryError("CREDENTIAL_PERMIT_SCOPE_MISMATCH")
            if current >= _timestamp(permit.expires_at, "expires_at"):
                raise CredentialBoundaryError("CREDENTIAL_PERMIT_EXPIRED")
            del self._issued[permit.permit_id]
            return CredentialAccessReceipt(
                permit_id=permit.permit_id,
                request_id=permit.request_id,
                provider_id=permit.provider_id,
                provider_config_revision=permit.provider_config_revision,
                purpose=permit.purpose,
                consumed_at=current.isoformat(),
                binding_revision=permit.binding_revision,
            )

    @property
    def outstanding_count(self) -> int:
        with self._lock:
            return len(self._issued)
