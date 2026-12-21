"""Application contract for an independently administered monotonic reference.

This module defines data shapes and local response validation only. It contains
no network client, credential handling, persistence, or production provider.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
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


class ReferenceAuthenticationRejected(ReferenceRejected):
    """Provider identity, signature, or authentication proof was invalid."""


class ReferenceAuthorizationRejected(ReferenceRejected):
    """The authenticated caller is not authorized for this repository or action."""


class ReferenceMalformedResponse(ReferenceRejected):
    """The provider response or signed statement has an invalid structure."""


class ReferenceFreshnessRejected(ReferenceRejected):
    """The signed response is stale, premature, replayed, or outside its validity window."""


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



@dataclass(frozen=True)
class ReferenceOperationRequest:
    """Canonical local binding for one enrollment or CAS operation."""
    operation_id: str
    operation: str
    repository_instance_id: str
    prior_generation: int | None
    expected_record_digest: str | None
    resulting_record_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.operation_id, str) or not self.operation_id.strip():
            raise ValueError("operation_id must be non-empty")
        if self.operation not in {"enroll", "compare_and_swap"}:
            raise ValueError("unsupported reference operation")
        if not isinstance(self.repository_instance_id, str) or not self.repository_instance_id.strip():
            raise ValueError("repository_instance_id must be non-empty")
        if self.operation == "enroll":
            if self.prior_generation is not None or self.expected_record_digest is not None:
                raise ValueError("enrollment must have no prior record")
        else:
            if type(self.prior_generation) is not int or self.prior_generation < 1:
                raise ValueError("CAS prior_generation must be positive")
            if not isinstance(self.expected_record_digest, str) or not _DIGEST_RE.fullmatch(self.expected_record_digest):
                raise ValueError("CAS expected_record_digest must be a SHA-256 digest")
        if not isinstance(self.resulting_record_digest, str) or not _DIGEST_RE.fullmatch(self.resulting_record_digest):
            raise ValueError("resulting_record_digest must be a SHA-256 digest")

    @property
    def request_digest(self) -> str:
        payload = {
            "schema_version": "0.1", "operation_id": self.operation_id,
            "operation": self.operation, "repository_instance_id": self.repository_instance_id,
            "prior_generation": self.prior_generation,
            "expected_record_digest": self.expected_record_digest,
            "resulting_record_digest": self.resulting_record_digest,
        }
        return sha256_digest(canonical_json(payload).encode("utf-8"))


def build_enrollment_request(initial_record: MonotonicReference, *, operation_id: str) -> ReferenceOperationRequest:
    if not isinstance(initial_record, MonotonicReference) or initial_record.generation != 1:
        raise ReferenceRejected("enrollment requires an initial generation-one record")
    return ReferenceOperationRequest(
        operation_id=operation_id, operation="enroll",
        repository_instance_id=initial_record.repository_instance_id,
        prior_generation=None, expected_record_digest=None,
        resulting_record_digest=reference_record_digest(initial_record),
    )


def build_compare_and_swap_request(
    expected: MonotonicReference, replacement: MonotonicReference, *, operation_id: str,
) -> ReferenceOperationRequest:
    if not isinstance(expected, MonotonicReference) or not isinstance(replacement, MonotonicReference):
        raise ReferenceRejected("CAS requires expected and replacement records")
    if expected.repository_instance_id != replacement.repository_instance_id:
        raise ReferenceRejected("CAS repository scope mismatch")
    if replacement.generation != expected.generation + 1:
        raise ReferenceRejected("CAS replacement must advance generation exactly once")
    return ReferenceOperationRequest(
        operation_id=operation_id, operation="compare_and_swap",
        repository_instance_id=expected.repository_instance_id,
        prior_generation=expected.generation,
        expected_record_digest=reference_record_digest(expected),
        resulting_record_digest=reference_record_digest(replacement),
    )


def validate_reference_receipt_for_request(
    receipt: ReferenceReceipt, request: ReferenceOperationRequest, *,
    resulting_record: MonotonicReference,
) -> ReferenceReceipt:
    """Bind a receipt to the exact request; does not authenticate the provider."""
    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    validate_reference_receipt(
        receipt, operation_id=request.operation_id,
        expected_repository_instance_id=request.repository_instance_id,
        prior_generation=request.prior_generation,
        resulting_record=resulting_record,
    )
    if reference_record_digest(resulting_record) != request.resulting_record_digest:
        raise ReferenceRejected("resulting record differs from the operation request")
    return receipt



class ReferenceOperationStatus(str, Enum):
    """Local interpretation of an operation lookup; not provider-authenticated."""
    NOT_SUBMITTED = "not_submitted"
    COMMITTED = "committed"
    CONFLICT = "conflict"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ReferenceOperationStatusResponse:
    operation_id: str
    request_digest: str
    status: ReferenceOperationStatus
    receipt: ReferenceReceipt | None = None
    resulting_record: MonotonicReference | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.operation_id, str) or not self.operation_id.strip():
            raise ValueError("operation_id must be non-empty")
        if not isinstance(self.request_digest, str) or not _DIGEST_RE.fullmatch(self.request_digest):
            raise ValueError("request_digest must be a SHA-256 digest")
        if not isinstance(self.status, ReferenceOperationStatus):
            raise ValueError("status must be a ReferenceOperationStatus")
        if self.status == ReferenceOperationStatus.COMMITTED:
            if not isinstance(self.receipt, ReferenceReceipt) or not isinstance(self.resulting_record, MonotonicReference):
                raise ValueError("committed status requires receipt and resulting record")
        elif self.receipt is not None or self.resulting_record is not None:
            raise ValueError("non-committed status cannot carry commit evidence")


def validate_operation_status_response(
    response: ReferenceOperationStatusResponse, request: ReferenceOperationRequest,
) -> ReferenceOperationStatusResponse:
    """Check status lookup binding; caller must authenticate/freshness-check provider."""
    if not isinstance(response, ReferenceOperationStatusResponse):
        raise ReferenceMalformedResponse("operation status response has an unsupported shape")
    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    if response.operation_id != request.operation_id:
        raise ReferenceRejected("operation status ID mismatch")
    if response.request_digest != request.request_digest:
        raise ReferenceConflict("operation ID is associated with a different request")
    if response.status == ReferenceOperationStatus.COMMITTED:
        validate_reference_receipt_for_request(
            response.receipt, request, resulting_record=response.resulting_record,
        )
    return response


@runtime_checkable
class MonotonicReferenceProvider(Protocol):
    """Authenticated authority contract; implementations must enforce atomic CAS.

    Implementations must distinguish absence from failure, authenticate and
    freshness-bind responses, and scope operations to the repository instance.
    Retries with the same operation ID and canonical request digest must be
    idempotent; reuse with changed content must conflict. A timeout leaves
    commit status unknown: query or retry the same operation ID and exact
    request, never mint a new ID for the same intent. Enrollment is atomic
    and one-time; CAS binds the complete expected record and exact replacement.
    Receipts do not validate checkpoint or transition proofs; Core verifies
    those independently.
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

REFERENCE_FRESHNESS_DOMAIN = "JARVIS_EVIDENCE_MONOTONIC_REFERENCE_FRESHNESS"


def build_reference_freshness_statement(
    record: MonotonicReference, *, nonce: str, issued_at: str, expires_at: str,
) -> bytes:
    """Build the exact canonical bytes a provider must sign for a read response."""
    if not isinstance(record, MonotonicReference):
        raise ReferenceRejected("freshness statement requires a reference record")
    if not isinstance(nonce, str) or len(nonce) < 32 or len(nonce) > 256:
        raise ReferenceRejected("freshness nonce must contain 32 to 256 characters")
    from datetime import datetime
    parsed = []
    for label, value in (("issued_at", issued_at), ("expires_at", expires_at)):
        if not isinstance(value, str):
            raise ReferenceRejected(f"{label} must be an ISO-8601 timestamp")
        try:
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ReferenceRejected(f"{label} must be an ISO-8601 timestamp") from exc
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ReferenceRejected(f"{label} must include a timezone")
        parsed.append(timestamp)
    if parsed[1] <= parsed[0]:
        raise ReferenceRejected("freshness expiry must be after issue time")
    statement = {
        "schema_version": "0.1",
        "repository_instance_id": record.repository_instance_id,
        "record_generation": record.generation,
        "record_digest": reference_record_digest(record),
        "nonce": nonce,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return canonical_json(statement).encode("utf-8")


def verify_reference_freshness(
    record: MonotonicReference, signature_envelope: dict[str, str], *,
    expected_nonce: str, trusted_provider_public_key_b64: str,
    expected_provider_key_id: str, now: "datetime",
    max_validity_seconds: int = 60,
) -> MonotonicReference:
    """Verify a nonce-bound, short-lived provider signature for an exact read record.

    The provider public key must come from an independently trusted provider
    identity configuration. The caller must generate a fresh unpredictable
    nonce for each read and enforce single use; this function cannot track
    nonce consumption or establish the provider's disaster-recovery monotonicity.
    """
    from datetime import datetime, timedelta, timezone
    from jarvis_core.evidence_signing import (
        EvidenceSigningError, verify_evidence_signature,
    )
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ReferenceRejected("verification time must be timezone-aware")
    if type(max_validity_seconds) is not int or not 1 <= max_validity_seconds <= 300:
        raise ReferenceRejected("maximum freshness validity must be between 1 and 300 seconds")
    try:
        message = verify_evidence_signature(
            signature_envelope,
            trusted_public_key_b64=trusted_provider_public_key_b64,
            expected_domain=REFERENCE_FRESHNESS_DOMAIN,
            expected_key_id=expected_provider_key_id,
        )
    except EvidenceSigningError as exc:
        raise ReferenceAuthenticationRejected("provider freshness signature is invalid") from exc
    try:
        import json
        statement = json.loads(message.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReferenceRejected("provider freshness statement is not valid UTF-8 JSON") from exc
    required = {
        "schema_version", "repository_instance_id", "record_generation",
        "record_digest", "nonce", "issued_at", "expires_at",
    }
    if not isinstance(statement, dict) or set(statement) != required:
        raise ReferenceRejected("provider freshness statement fields are invalid")
    if message != canonical_json(statement).encode("utf-8"):
        raise ReferenceRejected("provider freshness statement is not canonical")
    if statement["schema_version"] != "0.1":
        raise ReferenceRejected("provider freshness schema is unsupported")
    if statement["repository_instance_id"] != record.repository_instance_id:
        raise ReferenceRejected("provider freshness repository scope mismatch")
    if statement["record_generation"] != record.generation:
        raise ReferenceRejected("provider freshness generation mismatch")
    if statement["record_digest"] != reference_record_digest(record):
        raise ReferenceRejected("provider freshness does not bind the exact record")
    if not isinstance(expected_nonce, str) or not 32 <= len(expected_nonce) <= 256:
        raise ReferenceRejected("expected freshness nonce is invalid")
    if statement["nonce"] != expected_nonce:
        raise ReferenceFreshnessRejected("provider freshness nonce mismatch")
    if not isinstance(statement["issued_at"], str) or not isinstance(statement["expires_at"], str):
        raise ReferenceMalformedResponse("provider read timestamps must be strings")
    if not isinstance(statement["issued_at"], str) or not isinstance(statement["expires_at"], str):
        raise ReferenceMalformedResponse("provider read timestamps must be strings")
    try:
        issued_at = datetime.fromisoformat(statement["issued_at"].replace("Z", "+00:00"))
        expires_at = datetime.fromisoformat(statement["expires_at"].replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ReferenceRejected("provider freshness timestamps are invalid") from exc
    if issued_at.tzinfo is None or issued_at.utcoffset() is None:
        raise ReferenceRejected("provider freshness issue time lacks a timezone")
    if expires_at.tzinfo is None or expires_at.utcoffset() is None:
        raise ReferenceRejected("provider freshness expiry lacks a timezone")
    current = now.astimezone(timezone.utc)
    issued = issued_at.astimezone(timezone.utc)
    expires = expires_at.astimezone(timezone.utc)
    if expires <= issued or expires - issued > timedelta(seconds=max_validity_seconds):
        raise ReferenceRejected("provider freshness validity window is invalid")
    if issued > current or current > expires:
        raise ReferenceRejected("provider freshness proof is not currently valid")
    return record


def build_reference_read_statement(
    repository_instance_id: str, record: MonotonicReference | None, *,
    nonce: str, issued_at: str, expires_at: str,
) -> bytes:
    """Build a signed present/absent read statement; absence is explicit."""
    if not isinstance(repository_instance_id, str) or not repository_instance_id.strip():
        raise ReferenceRejected("repository scope must be non-empty")
    if record is not None and (
        not isinstance(record, MonotonicReference)
        or record.repository_instance_id != repository_instance_id
    ):
        raise ReferenceRejected("read record repository scope mismatch")
    if not isinstance(nonce, str) or not 32 <= len(nonce) <= 256:
        raise ReferenceRejected("read nonce must contain 32 to 256 characters")
    from datetime import datetime
    parsed = []
    for label, value in (("issued_at", issued_at), ("expires_at", expires_at)):
        if not isinstance(value, str):
            raise ReferenceRejected(f"{label} must be an ISO-8601 timestamp")
        try:
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ReferenceRejected(f"{label} must be an ISO-8601 timestamp") from exc
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ReferenceRejected(f"{label} must include a timezone")
        parsed.append(timestamp)
    if parsed[1] <= parsed[0]:
        raise ReferenceRejected("read expiry must be after issue time")
    statement = {
        "schema_version": "0.1",
        "status": "present" if record is not None else "absent",
        "repository_instance_id": repository_instance_id,
        "record_generation": record.generation if record is not None else None,
        "record_digest": reference_record_digest(record) if record is not None else None,
        "nonce": nonce,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return canonical_json(statement).encode("utf-8")


def verify_reference_read_response(
    record: MonotonicReference | None, signature_envelope: dict[str, str], *,
    requested_repository_instance_id: str, expected_nonce: str,
    trusted_provider_public_key_b64: str, expected_provider_key_id: str,
    now: "datetime", previously_observed: MonotonicReference | None = None,
    max_validity_seconds: int = 60,
) -> MonotonicReference | None:
    """Verify signed present/absent response before accepting its read result.

    A plain provider None is never proof of absence: callers must supply the
    signed envelope. The caller owns unpredictable nonce generation and
    single-use consumption.
    """
    from datetime import datetime, timedelta, timezone
    from jarvis_core.evidence_signing import EvidenceSigningError, verify_evidence_signature
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ReferenceRejected("verification time must be timezone-aware")
    if not isinstance(expected_nonce, str) or not 32 <= len(expected_nonce) <= 256:
        raise ReferenceRejected("expected read nonce is invalid")
    if type(max_validity_seconds) is not int or not 1 <= max_validity_seconds <= 300:
        raise ReferenceRejected("maximum read validity must be between 1 and 300 seconds")
    try:
        message = verify_evidence_signature(
            signature_envelope,
            trusted_public_key_b64=trusted_provider_public_key_b64,
            expected_domain=REFERENCE_FRESHNESS_DOMAIN,
            expected_key_id=expected_provider_key_id,
        )
    except EvidenceSigningError as exc:
        raise ReferenceAuthenticationRejected("provider read signature is invalid") from exc
    try:
        import json
        statement = json.loads(message.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReferenceMalformedResponse("provider read statement is not valid UTF-8 JSON") from exc
    required = {
        "schema_version", "status", "repository_instance_id",
        "record_generation", "record_digest", "nonce", "issued_at", "expires_at",
    }
    if not isinstance(statement, dict) or set(statement) != required:
        raise ReferenceMalformedResponse("provider read statement fields are invalid")
    if message != canonical_json(statement).encode("utf-8"):
        raise ReferenceRejected("provider read statement is not canonical")
    if statement["schema_version"] != "0.1":
        raise ReferenceMalformedResponse("provider read schema is unsupported")
    if (not isinstance(statement["repository_instance_id"], str)
            or statement["repository_instance_id"] != requested_repository_instance_id):
        raise ReferenceRejected("provider read repository scope mismatch")
    if not isinstance(statement["nonce"], str):
        raise ReferenceMalformedResponse("provider read nonce is malformed")
    if statement["nonce"] != expected_nonce:
        raise ReferenceFreshnessRejected("provider read nonce mismatch")
    if not isinstance(statement["status"], str):
        raise ReferenceMalformedResponse("provider read status is malformed")
    if statement["status"] == "absent":
        if record is not None or statement["record_generation"] is not None or statement["record_digest"] is not None:
            raise ReferenceRejected("signed absence response contains record data")
    elif statement["status"] == "present":
        if not isinstance(record, MonotonicReference):
            raise ReferenceRejected("signed present response has no reference record")
        if record.repository_instance_id != requested_repository_instance_id:
            raise ReferenceRejected("read record repository scope mismatch")
        if type(statement["record_generation"]) is not int:
            raise ReferenceMalformedResponse("provider read generation is malformed")
        if not isinstance(statement["record_digest"], str):
            raise ReferenceMalformedResponse("provider read digest is malformed")
        if (statement["record_generation"] != record.generation
                or statement["record_digest"] != reference_record_digest(record)):
            raise ReferenceRejected("provider read does not bind the exact record")
    else:
        raise ReferenceRejected("provider read status is invalid")
    try:
        issued_at = datetime.fromisoformat(statement["issued_at"].replace("Z", "+00:00"))
        expires_at = datetime.fromisoformat(statement["expires_at"].replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ReferenceMalformedResponse("provider read timestamps are invalid") from exc
    if issued_at.tzinfo is None or issued_at.utcoffset() is None or expires_at.tzinfo is None or expires_at.utcoffset() is None:
        raise ReferenceMalformedResponse("provider read timestamps require timezones")
    issued, expires, current = (
        issued_at.astimezone(timezone.utc), expires_at.astimezone(timezone.utc),
        now.astimezone(timezone.utc),
    )
    if expires <= issued or expires - issued > timedelta(seconds=max_validity_seconds):
        raise ReferenceFreshnessRejected("provider read validity window is invalid")
    if issued > current or current > expires:
        raise ReferenceFreshnessRejected("provider read proof is not currently valid")
    # A signed absence is still a conflict if this client previously observed a record.
    return validate_reference_read(
        record, requested_repository_instance_id=requested_repository_instance_id,
        previously_observed=previously_observed,
    )


REFERENCE_OPERATION_STATUS_DOMAIN = "JARVIS_EVIDENCE_MONOTONIC_REFERENCE_OPERATION_STATUS"


def _operation_status_binding(
    request: ReferenceOperationRequest,
    response: ReferenceOperationStatusResponse,
) -> dict:
    validate_operation_status_response(response, request)
    return {
        "schema_version": "0.1",
        "operation_id": request.operation_id,
        "request_digest": request.request_digest,
        "repository_instance_id": request.repository_instance_id,
        "status": response.status.value,
        "receipt_digest": (
            sha256_digest(canonical_json({
                "operation_id": response.receipt.operation_id,
                "repository_instance_id": response.receipt.repository_instance_id,
                "prior_generation": response.receipt.prior_generation,
                "resulting_generation": response.receipt.resulting_generation,
                "resulting_record_digest": response.receipt.resulting_record_digest,
            }).encode("utf-8")) if response.receipt is not None else None
        ),
        "resulting_record_digest": (
            reference_record_digest(response.resulting_record)
            if response.resulting_record is not None else None
        ),
    }


def build_reference_operation_status_statement(
    request: ReferenceOperationRequest,
    response: ReferenceOperationStatusResponse, *,
    nonce: str, issued_at: str, expires_at: str,
) -> bytes:
    """Build canonical signed bytes binding a status result to one exact request."""
    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    if not isinstance(nonce, str) or not 32 <= len(nonce) <= 256:
        raise ReferenceRejected("operation status nonce must contain 32 to 256 characters")
    from datetime import datetime
    parsed = []
    for label, value in (("issued_at", issued_at), ("expires_at", expires_at)):
        if not isinstance(value, str):
            raise ReferenceRejected(f"{label} must be a timezone-aware ISO-8601 string")
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ReferenceRejected(f"{label} is invalid") from exc
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ReferenceRejected(f"{label} must include a timezone")
        parsed.append(stamp)
    if parsed[1] <= parsed[0]:
        raise ReferenceRejected("operation status expiry must follow issue time")
    statement = _operation_status_binding(request, response)
    statement.update({"nonce": nonce, "issued_at": issued_at, "expires_at": expires_at})
    return canonical_json(statement).encode("utf-8")


def verify_reference_operation_status_response(
    response: ReferenceOperationStatusResponse,
    request: ReferenceOperationRequest,
    signature_envelope: dict[str, str], *,
    expected_nonce: str, trusted_provider_public_key_b64: str,
    expected_provider_key_id: str, now: "datetime",
    max_validity_seconds: int = 60,
) -> ReferenceOperationStatusResponse:
    """Authenticate and freshness-bind a status response to its exact operation.

    The caller must generate an unpredictable nonce per lookup and enforce
    single use. This verifies the provider signature and local response binding;
    it does not provide a durable operation ledger or remote linearizability.
    """
    from datetime import datetime, timedelta, timezone
    from jarvis_core.evidence_signing import EvidenceSigningError, verify_evidence_signature
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ReferenceRejected("verification time must be timezone-aware")
    if not isinstance(expected_nonce, str) or not 32 <= len(expected_nonce) <= 256:
        raise ReferenceRejected("expected operation status nonce is invalid")
    if type(max_validity_seconds) is not int or not 1 <= max_validity_seconds <= 300:
        raise ReferenceRejected("maximum operation status validity must be between 1 and 300 seconds")
    try:
        message = verify_evidence_signature(
            signature_envelope, trusted_public_key_b64=trusted_provider_public_key_b64,
            expected_domain=REFERENCE_OPERATION_STATUS_DOMAIN,
            expected_key_id=expected_provider_key_id,
        )
    except EvidenceSigningError as exc:
        raise ReferenceAuthenticationRejected("provider operation status signature is invalid") from exc
    import json
    try:
        statement = json.loads(message.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReferenceMalformedResponse("operation status statement is not valid UTF-8 JSON") from exc
    required = {
        "schema_version", "operation_id", "request_digest", "repository_instance_id",
        "status", "receipt_digest", "resulting_record_digest", "nonce", "issued_at", "expires_at",
    }
    if not isinstance(statement, dict) or set(statement) != required:
        raise ReferenceMalformedResponse("operation status statement fields are invalid")
    if message != canonical_json(statement).encode("utf-8"):
        raise ReferenceMalformedResponse("operation status statement is not canonical")
    if statement["schema_version"] != "0.1":
        raise ReferenceMalformedResponse("operation status schema is unsupported")
    if not isinstance(statement["nonce"], str) or statement["nonce"] != expected_nonce:
        raise ReferenceFreshnessRejected("operation status nonce mismatch")
    if not isinstance(statement["issued_at"], str) or not isinstance(statement["expires_at"], str):
        raise ReferenceMalformedResponse("operation status timestamps must be strings")
    try:
        issued = datetime.fromisoformat(statement["issued_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(statement["expires_at"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReferenceMalformedResponse("operation status timestamps are invalid") from exc
    if issued.tzinfo is None or issued.utcoffset() is None or expires.tzinfo is None or expires.utcoffset() is None:
        raise ReferenceMalformedResponse("operation status timestamps require timezones")
    issued, expires, current = issued.astimezone(timezone.utc), expires.astimezone(timezone.utc), now.astimezone(timezone.utc)
    if expires <= issued or expires - issued > timedelta(seconds=max_validity_seconds) or issued > current or current > expires:
        raise ReferenceFreshnessRejected("operation status proof is outside its validity window")
    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    if statement["operation_id"] != request.operation_id or statement["request_digest"] != request.request_digest:
        raise ReferenceConflict("signed operation status does not bind the exact request")
    if statement["repository_instance_id"] != request.repository_instance_id:
        raise ReferenceRejected("signed operation status repository scope mismatch")
    try:
        expected = _operation_status_binding(request, response)
    except (ReferenceRejected, ReferenceConflict, ReferenceMalformedResponse):
        raise
    if any(statement.get(key) != value for key, value in expected.items()):
        raise ReferenceMalformedResponse("signed status does not match the supplied response")
    return validate_operation_status_response(response, request)


def verify_retained_reference_operation_status_observation(
    response: ReferenceOperationStatusResponse,
    request: ReferenceOperationRequest,
    signature_envelope: dict[str, str], *,
    trusted_provider_public_key_b64: str,
    expected_provider_key_id: str,
    max_validity_seconds: int = 300,
) -> ReferenceOperationStatusResponse:
    """Re-verify a retained signed observation without treating it as fresh.

    This validates the historical Ed25519 signature, canonical statement,
    request/response binding, nonce shape, and bounded signed validity window.
    It deliberately does not compare that window with the current time and
    does not prove nonce single-use. Callers must retain their nonce-consumption
    record separately and must use the live verifier before authorizing action.
    """
    import json
    from datetime import datetime, timedelta
    from jarvis_core.evidence_signing import (
        EvidenceSigningError, verify_evidence_signature,
    )

    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    if type(max_validity_seconds) is not int or not 1 <= max_validity_seconds <= 300:
        raise ReferenceRejected("maximum retained validity must be between 1 and 300 seconds")
    try:
        message = verify_evidence_signature(
            signature_envelope,
            trusted_public_key_b64=trusted_provider_public_key_b64,
            expected_domain=REFERENCE_OPERATION_STATUS_DOMAIN,
            expected_key_id=expected_provider_key_id,
        )
    except EvidenceSigningError as exc:
        raise ReferenceAuthenticationRejected(
            "retained provider operation status signature is invalid"
        ) from exc
    try:
        statement = json.loads(message.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReferenceMalformedResponse(
            "retained operation status statement is not valid UTF-8 JSON"
        ) from exc
    required = {
        "schema_version", "operation_id", "request_digest", "repository_instance_id",
        "status", "receipt_digest", "resulting_record_digest", "nonce", "issued_at", "expires_at",
    }
    if not isinstance(statement, dict) or set(statement) != required:
        raise ReferenceMalformedResponse("retained operation status statement fields are invalid")
    if message != canonical_json(statement).encode("utf-8"):
        raise ReferenceMalformedResponse("retained operation status statement is not canonical")
    if statement["schema_version"] != "0.1":
        raise ReferenceMalformedResponse("retained operation status schema is unsupported")
    nonce = statement["nonce"]
    if not isinstance(nonce, str) or not 32 <= len(nonce) <= 256:
        raise ReferenceMalformedResponse("retained operation status nonce is malformed")
    if not isinstance(statement["issued_at"], str) or not isinstance(statement["expires_at"], str):
        raise ReferenceMalformedResponse("retained operation status timestamps must be strings")
    try:
        issued = datetime.fromisoformat(statement["issued_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(statement["expires_at"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReferenceMalformedResponse("retained operation status timestamps are invalid") from exc
    if (issued.tzinfo is None or issued.utcoffset() is None
            or expires.tzinfo is None or expires.utcoffset() is None):
        raise ReferenceMalformedResponse("retained operation status timestamps require timezones")
    if expires <= issued or expires - issued > timedelta(seconds=max_validity_seconds):
        raise ReferenceMalformedResponse("retained operation status validity window is invalid")
    if not isinstance(response, ReferenceOperationStatusResponse):
        raise ReferenceRejected("operation status response has an unsupported shape")
    expected = _operation_status_binding(request, response)
    if any(statement.get(key) != value for key, value in expected.items()):
        raise ReferenceConflict("retained signed observation does not bind the supplied response")
    return validate_operation_status_response(response, request)


@dataclass(frozen=True)
class RetainedOperationStatusAuditItem:
    """Result for one retained signed operation-status observation."""
    index: int
    operation_id: str | None
    status: str | None
    key_id: str | None
    verified: bool
    error: str | None = None


@dataclass(frozen=True)
class RetainedOperationStatusAuditReport:
    """Deterministic summary of a caller-supplied retained history."""
    total: int
    verified: int
    rejected: int
    items: tuple[RetainedOperationStatusAuditItem, ...]


def audit_retained_reference_operation_status_history(
    request: ReferenceOperationRequest,
    history: list[dict],
    *,
    trusted_provider_keys: dict[str, str],
    max_validity_seconds: int = 300,
) -> RetainedOperationStatusAuditReport:
    """Verify every signed entry in a retained ledger history.

    trusted_provider_keys must come from an independently administered trust
    source and maps key IDs to canonical Ed25519 public-key Base64. The report
    audits the supplied snapshot; it does not prove completeness, freshness,
    global or cross-process nonce single-use, or rollback resistance; repeated nonces are detected within this supplied batch.
    """
    from jarvis_core.evidence_signing import EvidenceSigningError

    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    if not isinstance(history, list):
        raise ReferenceRejected("retained history must be a list")
    if not isinstance(trusted_provider_keys, dict) or any(
        not isinstance(key_id, str) or not key_id
        or not isinstance(public_key, str) or not public_key
        for key_id, public_key in trusted_provider_keys.items()
    ):
        raise ReferenceRejected("trusted provider key map has an invalid shape")

    items = []
    seen_nonce_fingerprints: set[str] = set()
    last_verified_status: ReferenceOperationStatus | None = None
    allowed_next = {
        ReferenceOperationStatus.NOT_SUBMITTED: {
            ReferenceOperationStatus.NOT_SUBMITTED, ReferenceOperationStatus.UNKNOWN,
            ReferenceOperationStatus.COMMITTED, ReferenceOperationStatus.CONFLICT,
        },
        ReferenceOperationStatus.UNKNOWN: {
            ReferenceOperationStatus.UNKNOWN, ReferenceOperationStatus.COMMITTED,
            ReferenceOperationStatus.CONFLICT,
        },
        ReferenceOperationStatus.COMMITTED: {ReferenceOperationStatus.COMMITTED},
        ReferenceOperationStatus.CONFLICT: {ReferenceOperationStatus.CONFLICT},
    }
    for index, entry in enumerate(history):
        operation_id = None
        status = None
        key_id = None
        try:
            if not isinstance(entry, dict) or set(entry) != {"response", "signature_envelope"}:
                raise ReferenceMalformedResponse("history entry fields are invalid")
            raw_response = entry["response"]
            envelope = entry["signature_envelope"]
            if not isinstance(raw_response, dict) or set(raw_response) != {
                "operation_id", "request_digest", "status", "receipt", "resulting_record"
            }:
                raise ReferenceMalformedResponse("history response fields are invalid")
            if not isinstance(envelope, dict) or set(envelope) != {
                "schema_version", "domain", "algorithm", "key_id",
                "key_fingerprint", "message_b64", "signature_b64",
            }:
                raise ReferenceMalformedResponse("history signature envelope fields are invalid")
            operation_id = raw_response["operation_id"]
            status = raw_response["status"]
            key_id = envelope["key_id"]
            if any(not isinstance(value, str) for value in envelope.values()):
                raise ReferenceMalformedResponse("history signature envelope values must be strings")
            if not isinstance(key_id, str) or key_id not in trusted_provider_keys:
                raise ReferenceAuthenticationRejected("historical provider key is not independently trusted")
            receipt_data = raw_response["receipt"]
            record_data = raw_response["resulting_record"]
            if receipt_data is not None and not isinstance(receipt_data, dict):
                raise ReferenceMalformedResponse("history receipt has an invalid shape")
            if record_data is not None and not isinstance(record_data, dict):
                raise ReferenceMalformedResponse("history resulting record has an invalid shape")
            receipt = ReferenceReceipt(**receipt_data) if receipt_data is not None else None
            record = MonotonicReference(**record_data) if record_data is not None else None
            response = ReferenceOperationStatusResponse(
                raw_response["operation_id"],
                raw_response["request_digest"],
                ReferenceOperationStatus(raw_response["status"]),
                receipt,
                record,
            )
            verify_retained_reference_operation_status_observation(
                response, request, envelope,
                trusted_provider_public_key_b64=trusted_provider_keys[key_id],
                expected_provider_key_id=key_id,
                max_validity_seconds=max_validity_seconds,
            )
            # Only inspect the nonce after the signature and statement binding
            # have been verified. Store a digest, never the nonce itself.
            from jarvis_core.evidence_signing import verify_evidence_signature
            import json
            signed_message = verify_evidence_signature(
                envelope,
                trusted_public_key_b64=trusted_provider_keys[key_id],
                expected_domain=REFERENCE_OPERATION_STATUS_DOMAIN,
                expected_key_id=key_id,
            )
            signed_statement = json.loads(signed_message.decode("utf-8"))
            nonce_fingerprint = sha256_digest(signed_statement["nonce"].encode("utf-8"))
            if nonce_fingerprint in seen_nonce_fingerprints:
                raise ReferenceMalformedResponse("duplicate nonce in supplied audit batch")
            seen_nonce_fingerprints.add(nonce_fingerprint)
            if (last_verified_status is not None
                    and response.status not in allowed_next[last_verified_status]):
                raise ReferenceConflict("retained operation status history regressed or changed terminal state")
            last_verified_status = response.status
            items.append(RetainedOperationStatusAuditItem(
                index, operation_id, status, key_id, True, None
            ))
        except (ReferenceRejected, ReferenceConflict, EvidenceSigningError, KeyError, TypeError, ValueError) as exc:
            items.append(RetainedOperationStatusAuditItem(
                index, operation_id, status, key_id, False, type(exc).__name__
            ))
    verified = sum(1 for item in items if item.verified)
    return RetainedOperationStatusAuditReport(
        total=len(items), verified=verified, rejected=len(items) - verified,
        items=tuple(items),
    )

def export_retained_operation_status_audit_report(
    request: ReferenceOperationRequest,
    history: list[dict],
    report: RetainedOperationStatusAuditReport,
) -> dict:
    """Build a deterministic, digest-bound summary of one audited history snapshot.

    The export contains hashes and audit outcomes, not provider public keys or
    raw signatures. Its digest detects accidental changes to this export; it
    is not a signature, trusted timestamp, completeness proof, or anti-rollback
    anchor. The caller must retain the source history and trust map separately.
    """
    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    if not isinstance(history, list):
        raise ReferenceRejected("retained history must be a list")
    if not isinstance(report, RetainedOperationStatusAuditReport):
        raise ReferenceRejected("audit report has an unsupported shape")
    if any(type(value) is not int or value < 0 for value in (
        report.total, report.verified, report.rejected
    )):
        raise ReferenceRejected("audit report counts must be non-negative integers")
    if report.total != len(history) or report.total != len(report.items):
        raise ReferenceRejected("audit report does not describe the supplied history")
    if report.verified != sum(1 for item in report.items if item.verified):
        raise ReferenceRejected("audit report verified count is inconsistent")
    if report.rejected != report.total - report.verified:
        raise ReferenceRejected("audit report rejected count is inconsistent")
    for index, item in enumerate(report.items):
        if not isinstance(item, RetainedOperationStatusAuditItem) or item.index != index:
            raise ReferenceRejected("audit report item ordering is inconsistent")
        if type(item.verified) is not bool:
            raise ReferenceRejected("audit report verification flag is invalid")
        if item.verified:
            if item.error is not None:
                raise ReferenceRejected("verified audit item cannot contain an error")
        elif not isinstance(item.error, str) or not item.error:
            raise ReferenceRejected("rejected audit item must contain an error category")
        entry = history[index]
        expected_operation_id = None
        expected_status = None
        expected_key_id = None
        if isinstance(entry, dict) and set(entry) == {"response", "signature_envelope"}:
            raw_response = entry["response"]
            envelope = entry["signature_envelope"]
            if isinstance(raw_response, dict) and set(raw_response) == {
                "operation_id", "request_digest", "status", "receipt", "resulting_record"
            }:
                expected_operation_id = raw_response["operation_id"]
                expected_status = raw_response["status"]
            if isinstance(envelope, dict) and set(envelope) == {
                "schema_version", "domain", "algorithm", "key_id",
                "key_fingerprint", "message_b64", "signature_b64",
            }:
                expected_key_id = envelope["key_id"]
        if (item.operation_id, item.status, item.key_id) != (
            expected_operation_id, expected_status, expected_key_id
        ):
            raise ReferenceRejected("audit report item does not match its history entry")
    try:
        history_bytes = canonical_json(history).encode("utf-8")
        body = {
            "schema_version": "0.1",
            "request_digest": request.request_digest,
            "history_digest": sha256_digest(history_bytes),
            "total": report.total,
            "verified": report.verified,
            "rejected": report.rejected,
            "items": [
                {
                    "index": item.index,
                    "operation_id": item.operation_id,
                    "status": item.status,
                    "key_id": item.key_id,
                    "verified": item.verified,
                    "error": item.error,
                }
                for item in report.items
            ],
        }
        body["report_digest"] = sha256_digest(canonical_json(body).encode("utf-8"))
        return body
    except (TypeError, ValueError) as exc:
        raise ReferenceRejected("audit history cannot be represented as canonical JSON") from exc



def verify_retained_operation_status_audit_report(
    request: ReferenceOperationRequest,
    history: list[dict],
    exported_report: dict,
) -> bool:
    """Verify an exported audit report against its request and retained snapshot.

    This validates canonical digests, aggregate counts, ordering, and visible
    per-entry projections. It deliberately does not repeat provider signature
    verification or establish history completeness, freshness, or anti-rollback.
    """
    if not isinstance(request, ReferenceOperationRequest):
        raise ReferenceRejected("operation request has an unsupported shape")
    if not isinstance(history, list):
        raise ReferenceRejected("retained history must be a list")
    if not isinstance(exported_report, dict) or set(exported_report) != {
        "schema_version", "request_digest", "history_digest", "total",
        "verified", "rejected", "items", "report_digest",
    }:
        raise ReferenceRejected("exported audit report has an unsupported shape")
    report = dict(exported_report)
    report_digest = report.pop("report_digest")
    if report.get("schema_version") != "0.1":
        raise ReferenceRejected("unknown audit report schema version")
    if report.get("request_digest") != request.request_digest:
        raise ReferenceRejected("audit report request binding does not match")
    try:
        expected_history_digest = sha256_digest(canonical_json(history).encode("utf-8"))
        if report.get("history_digest") != expected_history_digest:
            raise ReferenceRejected("audit report history binding does not match")
        if type(report_digest) is not str or report_digest != sha256_digest(
            canonical_json(report).encode("utf-8")
        ):
            raise ReferenceRejected("audit report digest is invalid")
        total = report.get("total")
        verified = report.get("verified")
        rejected = report.get("rejected")
        items = report.get("items")
        if any(type(value) is not int or value < 0 for value in (total, verified, rejected)):
            raise ReferenceRejected("audit report counts must be non-negative integers")
        if not isinstance(items, list) or total != len(history) or total != len(items):
            raise ReferenceRejected("audit report item count is inconsistent")
        if verified + rejected != total:
            raise ReferenceRejected("audit report aggregate counts are inconsistent")
        verified_items = 0
        for index, (entry, item) in enumerate(zip(history, items)):
            if not isinstance(item, dict) or set(item) != {
                "index", "operation_id", "status", "key_id", "verified", "error",
            }:
                raise ReferenceRejected("audit report item has an unsupported shape")
            if type(item["index"]) is not int or item["index"] != index:
                raise ReferenceRejected("audit report item ordering is inconsistent")
            if type(item["verified"]) is not bool:
                raise ReferenceRejected("audit report verification flag is invalid")
            if item["verified"]:
                verified_items += 1
                if item["error"] is not None:
                    raise ReferenceRejected("verified audit item cannot contain an error")
            elif not isinstance(item["error"], str) or not item["error"]:
                raise ReferenceRejected("rejected audit item must contain an error category")
            expected_operation_id = expected_status = expected_key_id = None
            if isinstance(entry, dict) and set(entry) == {"response", "signature_envelope"}:
                raw_response = entry["response"]
                envelope = entry["signature_envelope"]
                if isinstance(raw_response, dict) and set(raw_response) == {
                    "operation_id", "request_digest", "status", "receipt", "resulting_record"
                }:
                    expected_operation_id = raw_response["operation_id"]
                    expected_status = raw_response["status"]
                if isinstance(envelope, dict) and set(envelope) == {
                    "schema_version", "domain", "algorithm", "key_id",
                    "key_fingerprint", "message_b64", "signature_b64",
                }:
                    expected_key_id = envelope["key_id"]
            if (item["operation_id"], item["status"], item["key_id"]) != (
                expected_operation_id, expected_status, expected_key_id
            ):
                raise ReferenceRejected("audit report item does not match retained history")
        if verified_items != verified or total - verified_items != rejected:
            raise ReferenceRejected("audit report aggregate counts do not match its items")
        return True
    except (TypeError, ValueError) as exc:
        raise ReferenceRejected("audit report or history is not canonical JSON") from exc
