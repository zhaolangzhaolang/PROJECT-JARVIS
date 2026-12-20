"""Core-only credential resolution guarded by a one-shot permit and binding revision.

The returned lease is intended for a tightly scoped Core-owned transport boundary.
It must never be passed to model/provider adapters, prompts, audit, or persistence.
"""
from __future__ import annotations

from dataclasses import dataclass
from threading import RLock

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
    """Resolve only after matching provider, permit, binding and native identity."""

    def __init__(
        self,
        broker: CredentialAccessBroker,
        bindings: CredentialBindingRegistry,
        store: WindowsCredentialManagerAdapter,
    ) -> None:
        self._broker = broker
        self._bindings = bindings
        self._store = store
        self._lock = RLock()

    def resolve(
        self, provider: ModelProvider, permit: CredentialAccessPermit, *,
        request_id: str, now: str,
    ) -> CredentialLease:
        if not isinstance(provider, ModelProvider):
            raise CredentialResolverError("CREDENTIAL_PROVIDER_INVALID")
        with self._lock:
            binding = self._bindings.get(provider.provider_id)
            if binding is None:
                raise CredentialResolverError("CREDENTIAL_BINDING_UNAVAILABLE")
            if (
                binding.credential_ref != provider.credential_ref
                or permit.credential_ref != binding.credential_ref
                or permit.provider_id != binding.provider_id
                or permit.binding_revision != binding.binding_revision
                or permit.provider_config_revision != provider.config_revision
                or permit.request_id != request_id
            ):
                raise CredentialResolverError("CREDENTIAL_BINDING_SCOPE_MISMATCH")
            try:
                self._broker.consume(
                    permit, provider=provider, request_id=request_id, now=now,
                )
            except CredentialBoundaryError as exc:
                raise CredentialResolverError(exc.code) from None
            try:
                secret = self._store.read(provider.provider_id)
            except CredentialStoreError as exc:
                raise CredentialResolverError(exc.code) from None
            except Exception:
                raise CredentialResolverError("CREDENTIAL_STORE_UNAVAILABLE") from None

            # Detect a concurrent revoke/rebind during the native read.
            latest = self._bindings.get(provider.provider_id)
            if latest != binding:
                _wipe(secret)
                raise CredentialResolverError("CREDENTIAL_BINDING_CHANGED")
            return CredentialLease(secret)
