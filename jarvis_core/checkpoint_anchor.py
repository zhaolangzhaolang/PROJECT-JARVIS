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


_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class CheckpointAnchorError(ValueError):
    """Raised when anchor enrollment or advancement violates trust/CAS rules."""


@runtime_checkable
class CheckpointAnchorStore(Protocol):
    def read(self) -> CheckpointAnchor | None: ...

    def enroll(self, *, key_id: str, public_key_b64: str) -> CheckpointAnchor: ...

    def advance(self, *, expected_digest: str | None, new_digest: str) -> CheckpointAnchor: ...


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
                self._anchor.key_id, self._anchor.public_key_b64, new_digest
            )
            return self._anchor
