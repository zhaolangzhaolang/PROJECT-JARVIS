"""OS-backed private-key storage contract for JARVIS Core.

Only the trusted Core process may hold a KeyVault implementation. Skills,
workers, model adapters and browser content must never receive this interface.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable


class KeyVaultError(RuntimeError):
    """Stable fail-closed error for owner private-key storage."""


@runtime_checkable
class KeyVault(Protocol):
    def store_private_key(self, owner_fingerprint: str, private_key: bytes) -> None:
        """Store private key bytes in OS-protected storage; never log or return them."""
        ...

    def load_private_key(self, owner_fingerprint: str) -> bytes:
        """Load private key bytes for Core-only signing."""
        ...

    def delete_private_key(self, owner_fingerprint: str) -> None:
        """Delete a credential during explicit cleanup or recovery."""
        ...


class InMemoryKeyVault:
    """Non-production test double. Never use for deployed owner credentials."""

    def __init__(self) -> None:
        self._items: dict[str, bytes] = {}

    def store_private_key(self, owner_fingerprint: str, private_key: bytes) -> None:
        if not isinstance(owner_fingerprint, str) or not owner_fingerprint.startswith("sha256:"):
            raise KeyVaultError("KEY_VAULT_FINGERPRINT_INVALID")
        if not isinstance(private_key, bytes) or len(private_key) != 32:
            raise KeyVaultError("KEY_VAULT_PRIVATE_KEY_INVALID")
        if owner_fingerprint in self._items:
            raise KeyVaultError("KEY_VAULT_CREDENTIAL_EXISTS")
        self._items[owner_fingerprint] = bytes(private_key)

    def load_private_key(self, owner_fingerprint: str) -> bytes:
        try:
            return bytes(self._items[owner_fingerprint])
        except KeyError as exc:
            raise KeyVaultError("KEY_VAULT_CREDENTIAL_NOT_FOUND") from exc

    def delete_private_key(self, owner_fingerprint: str) -> None:
        self._items.pop(owner_fingerprint, None)
