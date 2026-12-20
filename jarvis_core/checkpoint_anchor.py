"""Independent checkpoint anchor interfaces and an in-memory test adapter.

The in-memory adapter is TEST ONLY. It is not durable and provides no protection
across process restarts. Production adapters require a separately approved trust
and retention boundary; SQLite must not implement this interface as its sole store.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from threading import RLock
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class CheckpointAnchor:
    key_id: str
    public_key_b64: str
    checkpoint_digest: str | None
    generation: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise CheckpointAnchorError("key_id must be non-empty")
        if not isinstance(self.public_key_b64, str) or not self.public_key_b64:
            raise CheckpointAnchorError("public_key_b64 must be non-empty")
        if self.checkpoint_digest is not None and (
            not isinstance(self.checkpoint_digest, str)
            or not _DIGEST_RE.fullmatch(self.checkpoint_digest)
        ):
            raise CheckpointAnchorError("checkpoint_digest must be null or a SHA-256 digest")
        if type(self.generation) is not int or self.generation < 1:
            raise CheckpointAnchorError("generation must be a positive integer")


_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class CheckpointAnchorError(ValueError):
    """Raised when anchor enrollment or advancement violates trust/CAS rules."""


@runtime_checkable
class CheckpointAnchorStore(Protocol):
    def read(self) -> CheckpointAnchor | None: ...

    def enroll(self, *, key_id: str, public_key_b64: str) -> CheckpointAnchor: ...

    def advance(self, *, expected_digest: str | None, new_digest: str) -> CheckpointAnchor: ...

    def rotate_key(
        self, *, expected_generation: int, expected_key_id: str,
        expected_public_key_b64: str, expected_digest: str | None,
        new_key_id: str, new_public_key_b64: str, transition_checkpoint_digest: str,
    ) -> CheckpointAnchor: ...


class InMemoryCheckpointAnchorStore:
    """TEST ONLY volatile anchor with explicit enrollment and compare-and-swap."""

    __test__ = False

    def __init__(self) -> None:
        self._anchor: CheckpointAnchor | None = None
        self._lock = RLock()

    def read(self) -> CheckpointAnchor | None:
        with self._lock:
            return self._anchor

    def enroll(self, *, key_id: str, public_key_b64: str) -> CheckpointAnchor:
        if not isinstance(key_id, str) or not key_id.strip():
            raise CheckpointAnchorError("key_id must be non-empty")
        if not isinstance(public_key_b64, str) or not public_key_b64:
            raise CheckpointAnchorError("public_key_b64 must be non-empty")
        try:
            public_key = base64.b64decode(public_key_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CheckpointAnchorError("public_key_b64 must be valid Base64") from exc
        if len(public_key) != 32 or base64.b64encode(public_key).decode("ascii") != public_key_b64:
            raise CheckpointAnchorError("public_key_b64 must be canonical 32-byte Ed25519 public key")
        with self._lock:
            if self._anchor is not None:
                raise CheckpointAnchorError("anchor is already enrolled")
            self._anchor = CheckpointAnchor(key_id, public_key_b64, None)
            return self._anchor

    def advance(self, *, expected_digest: str | None, new_digest: str) -> CheckpointAnchor:
        if expected_digest is not None and (
            not isinstance(expected_digest, str) or not _DIGEST_RE.fullmatch(expected_digest)
        ):
            raise CheckpointAnchorError("expected_digest must be null or a SHA-256 digest")
        if not isinstance(new_digest, str) or not _DIGEST_RE.fullmatch(new_digest):
            raise CheckpointAnchorError("new_digest must be a SHA-256 digest")
        with self._lock:
            if self._anchor is None:
                raise CheckpointAnchorError("anchor is not enrolled")
            if self._anchor.checkpoint_digest != expected_digest:
                raise CheckpointAnchorError("anchor compare-and-swap conflict")
            self._anchor = CheckpointAnchor(
                self._anchor.key_id, self._anchor.public_key_b64, new_digest,
                self._anchor.generation,
            )
            return self._anchor


    def rotate_key(
        self, *, expected_generation: int, expected_key_id: str,
        expected_public_key_b64: str, expected_digest: str | None,
        new_key_id: str, new_public_key_b64: str,
        transition_checkpoint_digest: str,
    ) -> CheckpointAnchor:
        """TEST ONLY generation-bound key handoff; caller must verify transition proofs."""
        if type(expected_generation) is not int or expected_generation < 1:
            raise CheckpointAnchorError("expected_generation must be a positive integer")
        if not isinstance(expected_key_id, str) or not expected_key_id.strip():
            raise CheckpointAnchorError("expected_key_id must be non-empty")
        if not isinstance(new_key_id, str) or not new_key_id.strip():
            raise CheckpointAnchorError("new_key_id must be non-empty")
        if new_key_id == expected_key_id:
            raise CheckpointAnchorError("rotation requires a distinct key ID")
        if not isinstance(expected_public_key_b64, str) or not expected_public_key_b64:
            raise CheckpointAnchorError("expected public key pin is invalid")
        if not isinstance(new_public_key_b64, str) or not new_public_key_b64:
            raise CheckpointAnchorError("new public key pin is invalid")
        try:
            new_public_key = base64.b64decode(new_public_key_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CheckpointAnchorError("new public key must be valid Base64") from exc
        if len(new_public_key) != 32 or base64.b64encode(new_public_key).decode("ascii") != new_public_key_b64:
            raise CheckpointAnchorError("new public key must be canonical 32-byte Ed25519 public key")
        if new_public_key_b64 == expected_public_key_b64:
            raise CheckpointAnchorError("rotation requires a distinct public key")
        if expected_digest is not None and (
            not isinstance(expected_digest, str) or not _DIGEST_RE.fullmatch(expected_digest)
        ):
            raise CheckpointAnchorError("expected_digest must be null or a SHA-256 digest")
        if not isinstance(transition_checkpoint_digest, str) or not _DIGEST_RE.fullmatch(transition_checkpoint_digest):
            raise CheckpointAnchorError("transition checkpoint digest must be a SHA-256 digest")
        with self._lock:
            current = self._anchor
            if current is None:
                raise CheckpointAnchorError("anchor is not enrolled")
            if (
                current.generation != expected_generation
                or current.key_id != expected_key_id
                or current.public_key_b64 != expected_public_key_b64
                or current.checkpoint_digest != expected_digest
            ):
                raise CheckpointAnchorError("anchor generation-bound rotation conflict")
            self._anchor = CheckpointAnchor(
                key_id=new_key_id,
                public_key_b64=new_public_key_b64,
                checkpoint_digest=transition_checkpoint_digest,
                generation=current.generation + 1,
            )
            return self._anchor
