"""Application contract for an independently administered monotonic reference.

This module defines data shapes and local response validation only. It contains
no network client, credential handling, persistence, or production provider.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from jarvis_core.provenance import canonical_json, sha256_digest

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class MonotonicReferenceError(RuntimeError):
    """Base error for fail-closed monotonic reference operations."""


class ReferenceUnavailable(MonotonicReferenceError):
    """The authority could not be reached; this is never equivalent to empty."""


class ReferenceConflict(MonotonicReferenceError):
    """The expected generation or record identity is stale."""


class ReferenceRejected(MonotonicReferenceError):
    """The authority rejected authentication, authorization, or request shape."""


@dataclass(frozen=True)
class MonotonicReference:
    repository_instance_id: str
    generation: int
    head_sequence: int
    head_digest: str | None
    key_id: str
    key_fingerprint: str
    record_version: str = "0.1"

    def __post_init__(self) -> None:
        for name in ("repository_instance_id", "key_id", "key_fingerprint"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be non-empty")
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("generation must be a positive integer")
        if type(self.head_sequence) is not int or self.head_sequence < 0:
            raise ValueError("head_sequence must be a non-negative integer")
        if self.head_digest is not None and (
            not isinstance(self.head_digest, str) or not _DIGEST_RE.fullmatch(self.head_digest)
        ):
            raise ValueError("head_digest must be null or a SHA-256 digest")
        if self.record_version != "0.1":
            raise ValueError("unsupported record_version")


@dataclass(frozen=True)
class ReferenceReceipt:
    operation_id: str
    repository_instance_id: str
    prior_generation: int | None
    resulting_generation: int
    resulting_record_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.operation_id, str) or not self.operation_id.strip():
            raise ValueError("operation_id must be non-empty")
        if not isinstance(self.repository_instance_id, str) or not self.repository_instance_id.strip():
            raise ValueError("repository_instance_id must be non-empty")
        if self.prior_generation is not None and (
            type(self.prior_generation) is not int or self.prior_generation < 1
        ):
            raise ValueError("prior_generation must be null or a positive integer")
        if type(self.resulting_generation) is not int or self.resulting_generation < 1:
            raise ValueError("resulting_generation must be a positive integer")
        expected = 1 if self.prior_generation is None else self.prior_generation + 1
        if self.resulting_generation != expected:
            raise ValueError("receipt generation transition is invalid")
        if not isinstance(self.resulting_record_digest, str) or not _DIGEST_RE.fullmatch(self.resulting_record_digest):
            raise ValueError("resulting_record_digest must be a SHA-256 digest")


def reference_record_digest(record: MonotonicReference) -> str:
    """Digest the complete versioned record in deterministic canonical form."""
    if not isinstance(record, MonotonicReference):
        raise TypeError("record must be a MonotonicReference")
    return sha256_digest(canonical_json({
        "repository_instance_id": record.repository_instance_id,
        "generation": record.generation,
        "head_sequence": record.head_sequence,
        "head_digest": record.head_digest,
        "key_id": record.key_id,
        "key_fingerprint": record.key_fingerprint,
        "record_version": record.record_version,
    }).encode("utf-8"))


def validate_reference_receipt(
    receipt: ReferenceReceipt, *, operation_id: str,
    expected_repository_instance_id: str,
    prior_generation: int | None,
    resulting_record: MonotonicReference,
) -> ReferenceReceipt:
    """Bind a provider receipt to the exact local request and resulting record.

    This checks response consistency only. It does not authenticate transport,
    prove response freshness, or establish that the provider is trustworthy.
    """
    if not isinstance(receipt, ReferenceReceipt):
        raise ReferenceRejected("provider receipt has an unsupported shape")
    if resulting_record.repository_instance_id != expected_repository_instance_id:
        raise ReferenceRejected("resulting record repository scope mismatch")
    if receipt.operation_id != operation_id:
        raise ReferenceRejected("provider receipt operation ID mismatch")
    if receipt.repository_instance_id != expected_repository_instance_id:
        raise ReferenceRejected("provider receipt repository scope mismatch")
    if receipt.prior_generation != prior_generation:
        raise ReferenceRejected("provider receipt prior generation mismatch")
    if receipt.resulting_generation != resulting_record.generation:
        raise ReferenceRejected("provider receipt resulting generation mismatch")
    if receipt.resulting_record_digest != reference_record_digest(resulting_record):
        raise ReferenceRejected("provider receipt does not bind the resulting record")
    return receipt


@runtime_checkable
class MonotonicReferenceProvider(Protocol):
    """Authenticated authority contract; implementations must enforce atomic CAS.

    Implementations must distinguish an absent record from provider failure,
    authenticate and freshness-bind every response, scope operations to the
    repository instance, and make retries with an identical operation ID and
    payload idempotent. A provider receipt does not validate checkpoint
    signatures or transition proofs; the Core must verify those independently.
    """

    def read(self, *, repository_instance_id: str) -> MonotonicReference | None: ...

    def enroll(
        self, *, repository_instance_id: str, initial_record: MonotonicReference,
        operation_id: str,
    ) -> ReferenceReceipt: ...

    def compare_and_swap(
        self, *, expected: MonotonicReference, replacement: MonotonicReference,
        operation_id: str,
    ) -> ReferenceReceipt: ...

def validate_reference_read(
    result: MonotonicReference | None, *,
    requested_repository_instance_id: str,
    previously_observed: MonotonicReference | None = None,
) -> MonotonicReference | None:
    """Validate a read result against scope and locally observed monotonicity.

    A higher generation is returned only as a candidate observation. Without
    an authenticated freshness proof, this function cannot establish that it
    is the authority's current state or reject a replayed higher-generation
    response from an old provider snapshot.
    """
    if (not isinstance(requested_repository_instance_id, str)
            or not requested_repository_instance_id.strip()):
        raise ReferenceRejected("requested repository scope must be non-empty")
    if previously_observed is not None:
        if not isinstance(previously_observed, MonotonicReference):
            raise ReferenceRejected("previously observed reference has an unsupported shape")
        if previously_observed.repository_instance_id != requested_repository_instance_id:
            raise ReferenceRejected("previously observed repository scope mismatch")
    if result is None:
        if previously_observed is not None:
            raise ReferenceConflict("provider read lost a previously observed reference")
        return None
    if not isinstance(result, MonotonicReference):
        raise ReferenceRejected("provider read has an unsupported shape")
    if result.repository_instance_id != requested_repository_instance_id:
        raise ReferenceRejected("provider read repository scope mismatch")
    if previously_observed is None:
        return result
    if result.generation < previously_observed.generation:
        raise ReferenceConflict("provider read generation moved backwards")
    if result.generation == previously_observed.generation:
        if reference_record_digest(result) != reference_record_digest(previously_observed):
            raise ReferenceConflict("provider read changed contents without advancing generation")
        return result
    return result
