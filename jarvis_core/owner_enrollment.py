"""Core-internal first-owner enrollment coordinator.

This module intentionally exposes no HTTP/IPC endpoint. The injected local
confirmation gate must be supplied only by a trusted desktop-shell boundary.
"""
from __future__ import annotations

import base64
import uuid
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.key_vault import KeyVault, KeyVaultError
from jarvis_core.owner_identity import owner_key_fingerprint
from jarvis_core.sqlite_store import SQLiteTaskRepository, StorageError, utc_now


class OwnerEnrollmentError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


class LocalEnrollmentGate(Protocol):
    def confirm_owner_fingerprint(self, fingerprint: str) -> bool:
        """Show the fingerprint in trusted local UI and return explicit confirmation."""
        ...


@dataclass(frozen=True)
class OwnerEnrollmentResult:
    owner_id: str
    key_fingerprint: str


class OwnerEnrollmentCoordinator:
    """Create an OS-vault key, verify read-back, then register only its public key."""

    def __init__(
        self,
        *,
        repository: SQLiteTaskRepository,
        key_vault: KeyVault,
        local_gate: LocalEnrollmentGate,
        clock=utc_now,
    ) -> None:
        if local_gate is None:
            raise OwnerEnrollmentError(
                "OWNER_LOCAL_CONFIRMATION_REQUIRED",
                "A trusted local desktop confirmation gate is required.",
            )
        self._repository = repository
        self._key_vault = key_vault
        self._local_gate = local_gate
        self._clock = clock

    def enroll_first_owner(self) -> OwnerEnrollmentResult:
        private = Ed25519PrivateKey.generate()
        private_bytes = private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        public_key_b64 = base64.b64encode(public_bytes).decode("ascii")
        fingerprint = owner_key_fingerprint(public_key_b64)
        stored = False

        try:
            self._key_vault.store_private_key(fingerprint, private_bytes)
            stored = True

            read_back = self._key_vault.load_private_key(fingerprint)
            if read_back != private_bytes or len(read_back) != 32:
                raise OwnerEnrollmentError(
                    "OWNER_KEY_VAULT_READBACK_MISMATCH",
                    "The OS credential did not return the generated private key.",
                )
            try:
                read_back_public = Ed25519PrivateKey.from_private_bytes(
                    read_back
                ).public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            except (TypeError, ValueError) as exc:
                raise OwnerEnrollmentError(
                    "OWNER_KEY_VAULT_KEY_INVALID",
                    "The stored credential is not a valid Ed25519 private key.",
                ) from exc
            if read_back_public != public_bytes:
                raise OwnerEnrollmentError(
                    "OWNER_KEY_VAULT_FINGERPRINT_MISMATCH",
                    "The OS credential does not match the generated owner identity.",
                )

            if self._local_gate.confirm_owner_fingerprint(fingerprint) is not True:
                raise OwnerEnrollmentError(
                    "OWNER_ENROLLMENT_NOT_CONFIRMED",
                    "Local owner enrollment was not explicitly confirmed.",
                )

            registration = self._repository.register_owner_identity(
                public_key_b64=public_key_b64,
                created_at=self._clock(),
            )
            return OwnerEnrollmentResult(
                owner_id=registration["owner_id"],
                key_fingerprint=registration["key_fingerprint"],
            )
        except Exception as exc:
            if stored:
                try:
                    self._key_vault.delete_private_key(fingerprint)
                except Exception as cleanup_exc:
                    raise OwnerEnrollmentError(
                        "OWNER_ENROLLMENT_CLEANUP_REQUIRED",
                        "Enrollment failed and the unregistered OS credential could not be deleted. "
                        f"Local cleanup is required for fingerprint {fingerprint}.",
                    ) from cleanup_exc
            if isinstance(exc, (OwnerEnrollmentError, StorageError, KeyVaultError)):
                raise
            raise OwnerEnrollmentError(
                "OWNER_ENROLLMENT_FAILED",
                "First-owner enrollment failed closed.",
            ) from exc
