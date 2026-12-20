"""Core-only credential resolution guarded by permit, binding revision and audit.

Secret leases remain inside Core-owned invocation code. They must never be
passed to provider/model adapters, prompts, audit, or persistence.
"""
from __future__ import annotations

from dataclasses import dataclass
from threading import RLock

from .credential_audit import (
    CredentialAuditLedger, CredentialAuditOperation, CredentialAuditReservation,
)
from .credential_boundary import (
    CredentialAccessBroker, CredentialAccessPermit, CredentialBoundaryError,
)
from .credential_provisioning import CredentialBindingRegistry
from .provider_routing import ModelProvider
from .windows_credential_manager import (
    CredentialStoreError, WindowsCredentialManagerAdapter,
)


class CredentialResolverError(RuntimeError):
    """Stable, non-secret resolver failure."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _wipe(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


@dataclass(slots=True)
class CredentialLease:
    """Short-lived mutable secret buffer owned by Core; close it promptly."""

    _value: bytearray
    _closed: bool = False

    def __enter__(self) -> "CredentialLease":
        if self._closed:
            raise CredentialResolverError("CREDENTIAL_LEASE_CLOSED")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            _wipe(self._value)
            self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed

    def core_bytes(self) -> memoryview:
        """Borrow a read-only view for Core-owned code; never hand it to adapters."""
        if self._closed:
            raise CredentialResolverError("CREDENTIAL_LEASE_CLOSED")
        return memoryview(self._value).toreadonly()


class CoreCredentialResolver:
    """Resolve credentials only through a pre-reserved, audited Core path."""

    def __init__(
        self,
        broker: CredentialAccessBroker,
        bindings: CredentialBindingRegistry,
        store: WindowsCredentialManagerAdapter,
        audit: CredentialAuditLedger | None = None,
    ) -> None:
        self._broker = broker
        self._bindings = bindings
        self._store = store
        self._audit = audit
        self._lock = RLock()

    def _commit_audit(
        self, reservation: CredentialAuditReservation | None, *,
        request_id: str, provider_id: str, config_revision: int,
        binding_revision: int, now: str, outcome: str,
    ) -> None:
        if reservation is None:
            return
        assert self._audit is not None
        self._audit.commit(
            reservation,
            request_id=request_id,
            provider_id=provider_id,
            provider_config_revision=config_revision,
            binding_revision=binding_revision,
            operation=CredentialAuditOperation.READ,
            event_timestamp=now,
            outcome_code=outcome,
        )

    def resolve(
        self, provider: ModelProvider, permit: CredentialAccessPermit, *,
        request_id: str, now: str,
    ) -> CredentialLease:
        if not isinstance(provider, ModelProvider):
            raise CredentialResolverError("CREDENTIAL_PROVIDER_INVALID")

        # Reserve before any binding/permit/native-store operation. In particular,
        # capacity exhaustion is guaranteed to happen before secret retrieval.
        reservation = self._audit.reserve() if self._audit is not None else None
        binding_revision = 0
        try:
            with self._lock:
                binding = self._bindings.get(provider.provider_id)
                if binding is None:
                    self._commit_audit(
                        reservation, request_id=request_id, provider_id=provider.provider_id,
                        config_revision=provider.config_revision, binding_revision=0,
                        now=now, outcome="BINDING_UNAVAILABLE",
                    )
                    reservation = None
                    raise CredentialResolverError("CREDENTIAL_BINDING_UNAVAILABLE")
                binding_revision = binding.binding_revision
                if (
                    binding.credential_ref != provider.credential_ref
                    or permit.credential_ref != binding.credential_ref
                    or permit.provider_id != binding.provider_id
                    or permit.binding_revision != binding.binding_revision
                    or permit.provider_config_revision != provider.config_revision
                    or permit.request_id != request_id
                ):
                    self._commit_audit(
                        reservation, request_id=request_id, provider_id=provider.provider_id,
                        config_revision=provider.config_revision,
                        binding_revision=binding_revision, now=now,
                        outcome="SCOPE_MISMATCH",
                    )
                    reservation = None
                    raise CredentialResolverError("CREDENTIAL_BINDING_SCOPE_MISMATCH")
                try:
                    self._broker.consume(
                        permit, provider=provider, request_id=request_id, now=now,
                    )
                except CredentialBoundaryError as exc:
                    self._commit_audit(
                        reservation, request_id=request_id, provider_id=provider.provider_id,
                        config_revision=provider.config_revision,
                        binding_revision=binding_revision, now=now,
                        outcome="PERMIT_REJECTED",
                    )
                    reservation = None
                    raise CredentialResolverError(exc.code) from None

                try:
                    secret = self._store.read(provider.provider_id)
                except CredentialStoreError as exc:
                    outcome = (
                        "STORE_NOT_FOUND" if exc.code == "CREDENTIAL_NOT_FOUND"
                        else "STORE_FAILURE"
                    )
                    self._commit_audit(
                        reservation, request_id=request_id, provider_id=provider.provider_id,
                        config_revision=provider.config_revision,
                        binding_revision=binding_revision, now=now, outcome=outcome,
                    )
                    reservation = None
                    raise CredentialResolverError(exc.code) from None
                except Exception:
                    self._commit_audit(
                        reservation, request_id=request_id, provider_id=provider.provider_id,
                        config_revision=provider.config_revision,
                        binding_revision=binding_revision, now=now, outcome="STORE_FAILURE",
                    )
                    reservation = None
                    raise CredentialResolverError("CREDENTIAL_STORE_UNAVAILABLE") from None

                # Detect a concurrent revoke/rebind during native read.
                latest = self._bindings.get(provider.provider_id)
                if latest != binding:
                    _wipe(secret)
                    self._commit_audit(
                        reservation, request_id=request_id, provider_id=provider.provider_id,
                        config_revision=provider.config_revision,
                        binding_revision=binding_revision, now=now,
                        outcome="BINDING_CHANGED",
                    )
                    reservation = None
                    raise CredentialResolverError("CREDENTIAL_BINDING_CHANGED")

                try:
                    self._commit_audit(
                        reservation, request_id=request_id, provider_id=provider.provider_id,
                        config_revision=provider.config_revision,
                        binding_revision=binding_revision, now=now,
                        outcome="AUTHORIZED_READ",
                    )
                    reservation = None
                except Exception:
                    # Never return secret material when the success audit cannot commit.
                    _wipe(secret)
                    raise
                return CredentialLease(secret)
        finally:
            if (reservation is not None and self._audit is not None
                and not reservation.completed):
                self._audit.release(reservation)
