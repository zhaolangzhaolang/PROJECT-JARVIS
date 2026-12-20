"""Explicit user-confirmation gate for ephemeral provider credential bindings.

This module stores opaque references only. It is not a vault, does not accept
secret material, and has no UI, OS keychain, persistence, or network access.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from contextlib import contextmanager
from threading import RLock, local
from typing import Iterator
from typing import Protocol

from .provider_routing import ModelProvider


_REF_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_PROVIDER_RE = _REF_RE


class CredentialProvisioningError(RuntimeError):
    """Stable, non-sensitive provisioning failure code."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class ProvisioningConfirmationVerifier(Protocol):
    """Atomically consume a single-use approval; never implemented by a model/adapter."""

    def consume_confirmation(
        self, confirmation_id: str, *, provider_id: str, credential_ref: str
    ) -> bool: ...


@dataclass(frozen=True, slots=True)
class CredentialBinding:
    provider_id: str
    credential_ref: str
    binding_revision: int
    confirmation_id: str


@dataclass(frozen=True, slots=True)
class CredentialBindingSnapshot:
    revision: int
    bindings: tuple[CredentialBinding, ...]


class CredentialBindingRegistry:
    """Process-local registry of confirmed opaque handles; never stores secrets."""

    def __init__(self, verifier: ProvisioningConfirmationVerifier, *, max_bindings: int = 256):
        if not callable(getattr(verifier, "consume_confirmation", None)):
            raise ValueError("trusted confirmation verifier required")
        if type(max_bindings) is not int or not 1 <= max_bindings <= 4096:
            raise ValueError("max_bindings must be between 1 and 4096")
        self._verifier = verifier
        self._max_bindings = max_bindings
        self._lock = RLock()
        self._guard_state = local()
        self._bindings: dict[str, CredentialBinding] = {}
        self._revision = 0

    def bind(
        self, provider: ModelProvider, *, credential_ref: str, confirmation_id: str
    ) -> CredentialBindingSnapshot:
        self._reject_reentrant_mutation()
        if not isinstance(provider, ModelProvider) or not provider.enabled:
            raise CredentialProvisioningError("CREDENTIAL_PROVIDER_NOT_ELIGIBLE")
        if not isinstance(credential_ref, str) or not _REF_RE.fullmatch(credential_ref):
            raise CredentialProvisioningError("CREDENTIAL_REFERENCE_INVALID")
        if credential_ref.startswith(("sk-", "ghp_", "github_pat_", "AKIA")):
            raise CredentialProvisioningError("CREDENTIAL_REFERENCE_INVALID")
        if not isinstance(confirmation_id, str) or not _PROVIDER_RE.fullmatch(confirmation_id):
            raise CredentialProvisioningError("CREDENTIAL_CONFIRMATION_INVALID")
        try:
            confirmed = self._verifier.consume_confirmation(
                confirmation_id, provider_id=provider.provider_id,
                credential_ref=credential_ref,
            )
        except Exception:
            raise CredentialProvisioningError("CREDENTIAL_CONFIRMATION_UNAVAILABLE") from None
        if confirmed is not True:
            raise CredentialProvisioningError("CREDENTIAL_CONFIRMATION_REQUIRED")
        with self._lock:
            current = self._bindings.get(provider.provider_id)
            if current is None and len(self._bindings) >= self._max_bindings:
                raise CredentialProvisioningError("CREDENTIAL_BINDING_CAPACITY_EXHAUSTED")
            if current is not None and current.credential_ref == credential_ref:
                raise CredentialProvisioningError("CREDENTIAL_BINDING_UNCHANGED")
            self._revision += 1
            self._bindings[provider.provider_id] = CredentialBinding(
                provider_id=provider.provider_id,
                credential_ref=credential_ref,
                binding_revision=self._revision,
                confirmation_id=confirmation_id,
            )
            return self.snapshot()

    def revoke(self, provider_id: str) -> CredentialBindingSnapshot:
        self._reject_reentrant_mutation()
        if not isinstance(provider_id, str) or not _PROVIDER_RE.fullmatch(provider_id):
            raise CredentialProvisioningError("CREDENTIAL_PROVIDER_ID_INVALID")
        with self._lock:
            if provider_id not in self._bindings:
                raise CredentialProvisioningError("CREDENTIAL_BINDING_NOT_FOUND")
            del self._bindings[provider_id]
            self._revision += 1
            return self.snapshot()

    def _reject_reentrant_mutation(self) -> None:
        if getattr(self._guard_state, "depth", 0):
            raise CredentialProvisioningError("CREDENTIAL_BINDING_BUSY")

    @contextmanager
    def guard(self, provider_id: str) -> Iterator[CredentialBinding | None]:
        """Pin a binding; same-thread callbacks cannot re-enter mutation APIs."""
        with self._lock:
            depth = getattr(self._guard_state, "depth", 0)
            self._guard_state.depth = depth + 1
            try:
                yield self._bindings.get(provider_id)
            finally:
                self._guard_state.depth = depth

    def get(self, provider_id: str) -> CredentialBinding | None:
        with self._lock:
            return self._bindings.get(provider_id)

    def snapshot(self) -> CredentialBindingSnapshot:
        with self._lock:
            return CredentialBindingSnapshot(
                self._revision,
                tuple(self._bindings[key] for key in sorted(self._bindings)),
            )
