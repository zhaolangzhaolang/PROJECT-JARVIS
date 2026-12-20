"""Core-owned, bounded audit reservations for provider source acquisition.

This V0.1 ledger is process-local and offline-only. It reserves audit capacity
before a future transport could be invoked; it never performs network I/O and
never stores source bytes, response bodies, URLs, credentials or exception text.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import hashlib
import json
import re
import secrets
from threading import RLock

from jarvis_core.provider_endpoint_identity import (
    EndpointIdentityTrustSnapshot,
    ProviderEndpointIdentity,
    endpoint_identity_is_verified,
)
from jarvis_core.provider_handling_evidence import (
    ProviderEvidenceStatus,
    ProviderEvidenceTrustSnapshot,
    ProviderHandlingEvidence,
    provider_evidence_status,
)
from jarvis_core.provider_http_request_plan import ProviderHttpRequestPlan
from jarvis_core.provider_http_response import ProviderHttpResponseReceipt
from jarvis_core.provider_source_locator import ProviderSourceLocator


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_EVENTS = 65_536
_ALLOWED_OUTCOMES = frozenset({
    "HTTP_RESPONSE_ACCEPTED",
    "TRANSPORT_FAILURE",
    "RESPONSE_REJECTED",
    "CANCELLED",
})


class ProviderAcquisitionAuditError(RuntimeError):
    """Stable, non-sensitive acquisition audit error."""


class ProviderAcquisitionOutcome(StrEnum):
    HTTP_RESPONSE_ACCEPTED = "HTTP_RESPONSE_ACCEPTED"
    TRANSPORT_FAILURE = "TRANSPORT_FAILURE"
    RESPONSE_REJECTED = "RESPONSE_REJECTED"
    CANCELLED = "CANCELLED"


@dataclass(frozen=True, slots=True)
class ProviderAcquisitionAuthorization:
    """Exact trusted metadata pinned before an acquisition attempt."""

    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_sha256: str
    endpoint_trust_revision: int
    evidence_id: str
    evidence_revision: int
    evidence_sha256: str
    evidence_trust_revision: int
    locator_sha256: str
    expected_source_sha256: str
    expected_media_type: str
    method: str
    request_plan_sha256: str

    def __post_init__(self) -> None:
        for value in (self.provider_id, self.endpoint_id, self.evidence_id):
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise ProviderAcquisitionAuditError("ACQUISITION_AUTHORIZATION_ID_INVALID")
        for value in (
            self.endpoint_identity_sha256, self.evidence_sha256,
            self.locator_sha256, self.expected_source_sha256,
            self.request_plan_sha256,
        ):
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise ProviderAcquisitionAuditError("ACQUISITION_AUTHORIZATION_DIGEST_INVALID")
        for value in (
            self.endpoint_revision, self.endpoint_trust_revision,
            self.evidence_revision, self.evidence_trust_revision,
        ):
            if type(value) is not int or value < 1:
                raise ProviderAcquisitionAuditError("ACQUISITION_AUTHORIZATION_REVISION_INVALID")
        if self.method not in {"GET", "HEAD"}:
            raise ProviderAcquisitionAuditError("ACQUISITION_METHOD_INVALID")
        if (
            not isinstance(self.expected_media_type, str)
            or not re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", self.expected_media_type)
        ):
            raise ProviderAcquisitionAuditError("ACQUISITION_MEDIA_TYPE_INVALID")


def _request_plan_digest(plan: ProviderHttpRequestPlan) -> str:
    value = {
        "provider_id": plan.provider_id,
        "endpoint_id": plan.endpoint_id,
        "endpoint_revision": plan.endpoint_revision,
        "endpoint_identity_sha256": plan.endpoint_identity_sha256,
        "locator_sha256": plan.locator_sha256,
        "connect_address": plan.connect_address,
        "port": plan.port,
        "tls_server_name": plan.tls_server_name,
        "tls_policy_id": plan.tls_policy_id,
        "http_authority": plan.http_authority,
        "method": plan.method,
        "request_target": plan.request_target,
        "headers": list(plan.headers),
        "body_sha256": hashlib.sha256(plan.body).hexdigest(),
        "follow_redirects": plan.follow_redirects,
        "allow_cookies": plan.allow_cookies,
        "forward_credentials": plan.forward_credentials,
        "use_proxy": plan.use_proxy,
        "content_encoding": plan.content_encoding,
        "max_response_bytes": plan.max_response_bytes,
        "connect_timeout_seconds": plan.connect_timeout_seconds,
        "read_timeout_seconds": plan.read_timeout_seconds,
        "total_timeout_seconds": plan.total_timeout_seconds,
        "protocol_profile_id": plan.protocol_profile_id,
    }
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def authorize_provider_acquisition(
    identity: ProviderEndpointIdentity,
    endpoint_trust: EndpointIdentityTrustSnapshot,
    evidence: ProviderHandlingEvidence,
    evidence_trust: ProviderEvidenceTrustSnapshot,
    locator: ProviderSourceLocator,
    request_plan: ProviderHttpRequestPlan,
    *,
    now: str,
) -> ProviderAcquisitionAuthorization:
    """Pin exact endpoint/evidence trust and request metadata; performs no I/O."""
    if not isinstance(identity, ProviderEndpointIdentity):
        raise ProviderAcquisitionAuditError("ENDPOINT_IDENTITY_REQUIRED")
    if not isinstance(endpoint_trust, EndpointIdentityTrustSnapshot):
        raise ProviderAcquisitionAuditError("ENDPOINT_TRUST_SNAPSHOT_REQUIRED")
    if not isinstance(evidence, ProviderHandlingEvidence):
        raise ProviderAcquisitionAuditError("EVIDENCE_RECORD_REQUIRED")
    if not isinstance(evidence_trust, ProviderEvidenceTrustSnapshot):
        raise ProviderAcquisitionAuditError("EVIDENCE_TRUST_SNAPSHOT_REQUIRED")
    if not isinstance(locator, ProviderSourceLocator):
        raise ProviderAcquisitionAuditError("SOURCE_LOCATOR_REQUIRED")
    if not isinstance(request_plan, ProviderHttpRequestPlan):
        raise ProviderAcquisitionAuditError("HTTP_REQUEST_PLAN_REQUIRED")
    if not endpoint_identity_is_verified(identity, endpoint_trust):
        raise ProviderAcquisitionAuditError("ENDPOINT_IDENTITY_NOT_TRUSTED")
    if provider_evidence_status(evidence, evidence_trust, now=now) is not ProviderEvidenceStatus.VERIFIED:
        raise ProviderAcquisitionAuditError("SOURCE_EVIDENCE_NOT_VERIFIED")
    if (
        evidence.provider_id != identity.provider_id
        or locator.provider_id != identity.provider_id
        or locator.endpoint_id != identity.endpoint_id
        or locator.endpoint_revision != identity.endpoint_revision
        or locator.endpoint_identity_sha256 != identity.identity_sha256
        or evidence.source_uri != locator.canonical_url
        or evidence.source_sha256 != evidence.source_sha256.lower()
        or request_plan.provider_id != identity.provider_id
        or request_plan.endpoint_id != identity.endpoint_id
        or request_plan.endpoint_revision != identity.endpoint_revision
        or request_plan.endpoint_identity_sha256 != identity.identity_sha256
        or request_plan.locator_sha256 != locator.locator_sha256
        or request_plan.method not in {"GET", "HEAD"}
    ):
        raise ProviderAcquisitionAuditError("ACQUISITION_BINDING_MISMATCH")
    return ProviderAcquisitionAuthorization(
        provider_id=identity.provider_id,
        endpoint_id=identity.endpoint_id,
        endpoint_revision=identity.endpoint_revision,
        endpoint_identity_sha256=identity.identity_sha256,
        endpoint_trust_revision=endpoint_trust.revision,
        evidence_id=evidence.evidence_id,
        evidence_revision=evidence.evidence_revision,
        evidence_sha256=evidence.evidence_sha256,
        evidence_trust_revision=evidence_trust.revision,
        locator_sha256=locator.locator_sha256,
        expected_source_sha256=evidence.source_sha256,
        expected_media_type=evidence.media_type.lower(),
        method=request_plan.method,
        request_plan_sha256=_request_plan_digest(request_plan),
    )


@dataclass(frozen=True, slots=True)
class ProviderAcquisitionAuditEvent:
    sequence: int
    request_id: str
    idempotency_key: str
    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_sha256: str
    endpoint_trust_revision: int
    evidence_id: str
    evidence_revision: int
    evidence_sha256: str
    evidence_trust_revision: int
    locator_sha256: str
    request_plan_sha256: str
    outcome: ProviderAcquisitionOutcome
    event_timestamp: str
    response_status: str
    artifact_sha256: str | None
    artifact_size_bytes: int | None

    def __post_init__(self) -> None:
        for value in (self.request_id, self.idempotency_key, self.provider_id, self.endpoint_id, self.evidence_id):
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_IDENTIFIER_INVALID")
        if type(self.sequence) is not int or self.sequence < 1:
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_SEQUENCE_INVALID")
        for value in (
            self.endpoint_revision, self.endpoint_trust_revision,
            self.evidence_revision, self.evidence_trust_revision,
        ):
            if type(value) is not int or value < 1:
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_REVISION_INVALID")
        for value in (
            self.endpoint_identity_sha256, self.evidence_sha256,
            self.locator_sha256, self.request_plan_sha256,
        ):
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_DIGEST_INVALID")
        if not isinstance(self.outcome, ProviderAcquisitionOutcome):
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_OUTCOME_INVALID")
        if not isinstance(self.response_status, str) or self.response_status not in _ALLOWED_OUTCOMES:
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_RESPONSE_STATUS_INVALID")
        if self.artifact_sha256 is not None and not _SHA256.fullmatch(self.artifact_sha256):
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_ARTIFACT_DIGEST_INVALID")
        if self.artifact_size_bytes is not None and (
            type(self.artifact_size_bytes) is not int or not 1 <= self.artifact_size_bytes <= 5 * 1024 * 1024
        ):
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_ARTIFACT_SIZE_INVALID")
        try:
            parsed = datetime.fromisoformat(self.event_timestamp.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_TIMESTAMP_INVALID") from None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_TIMESTAMP_TIMEZONE_REQUIRED")
        if self.outcome is ProviderAcquisitionOutcome.HTTP_RESPONSE_ACCEPTED:
            if self.artifact_sha256 is None or self.artifact_size_bytes is None:
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_ACCEPTED_RECEIPT_REQUIRED")
        elif self.artifact_sha256 is not None or self.artifact_size_bytes is not None:
            raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_FAILURE_MUST_NOT_CARRY_ARTIFACT")


class ProviderAcquisitionAuditReservation:
    """Opaque, ledger-bound, single-use audit capacity reservation."""

    __slots__ = ("_token", "_completed", "_authorization", "_request_id", "_idempotency_key")

    def __init__(
        self, token: str, authorization: ProviderAcquisitionAuthorization,
        request_id: str, idempotency_key: str,
    ) -> None:
        self._token = token
        self._completed = False
        self._authorization = authorization
        self._request_id = request_id
        self._idempotency_key = idempotency_key

    @property
    def completed(self) -> bool:
        return self._completed


class ProviderAcquisitionAuditLedger:
    """Bounded process-local append-only ledger with atomic pre-transport reserve."""

    def __init__(self, *, capacity: int = 1024) -> None:
        if type(capacity) is not int or not 1 <= capacity <= _MAX_EVENTS:
            raise ValueError("ACQUISITION_AUDIT_CAPACITY_INVALID")
        self._capacity = capacity
        self._events: list[ProviderAcquisitionAuditEvent] = []
        self._reservations: dict[str, ProviderAcquisitionAuditReservation] = {}
        self._idempotency: dict[str, str] = {}
        self._lock = RLock()

    @property
    def snapshot(self) -> tuple[ProviderAcquisitionAuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    @property
    def outstanding_reservations(self) -> int:
        with self._lock:
            return len(self._reservations)

    def reserve(
        self,
        authorization: ProviderAcquisitionAuthorization,
        *,
        request_id: str,
        idempotency_key: str,
    ) -> ProviderAcquisitionAuditReservation:
        if not isinstance(authorization, ProviderAcquisitionAuthorization):
            raise ProviderAcquisitionAuditError("ACQUISITION_AUTHORIZATION_REQUIRED")
        for value in (request_id, idempotency_key):
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_IDENTIFIER_INVALID")
        with self._lock:
            if idempotency_key in self._idempotency:
                raise ProviderAcquisitionAuditError("ACQUISITION_IDEMPOTENCY_REPLAY")
            if len(self._events) + len(self._reservations) >= self._capacity:
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_CAPACITY_EXHAUSTED")
            token = secrets.token_urlsafe(24)
            reservation = ProviderAcquisitionAuditReservation(
                token, authorization, request_id, idempotency_key
            )
            self._reservations[token] = reservation
            self._idempotency[idempotency_key] = token
            return reservation

    def commit(
        self,
        reservation: ProviderAcquisitionAuditReservation,
        *,
        outcome: ProviderAcquisitionOutcome,
        event_timestamp: str,
        response_receipt: ProviderHttpResponseReceipt | None = None,
    ) -> ProviderAcquisitionAuditEvent:
        with self._lock:
            token = getattr(reservation, "_token", None)
            if (
                not isinstance(reservation, ProviderAcquisitionAuditReservation)
                or reservation.completed
                or self._reservations.get(token) is not reservation
            ):
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_RESERVATION_INVALID")
            self._reservations.pop(token)
            reservation._completed = True
            auth = reservation._authorization
            artifact_sha256 = None
            artifact_size_bytes = None
            response_status = outcome.value
            if outcome is ProviderAcquisitionOutcome.HTTP_RESPONSE_ACCEPTED:
                if not isinstance(response_receipt, ProviderHttpResponseReceipt):
                    raise ProviderAcquisitionAuditError("ACQUISITION_RESPONSE_RECEIPT_REQUIRED")
                if (
                    response_receipt.provider_id != auth.provider_id
                    or response_receipt.endpoint_id != auth.endpoint_id
                    or response_receipt.endpoint_revision != auth.endpoint_revision
                    or response_receipt.endpoint_identity_sha256 != auth.endpoint_identity_sha256
                    or response_receipt.locator_sha256 != auth.locator_sha256
                    or response_receipt.body_sha256 != auth.expected_source_sha256
                    or response_receipt.media_type != auth.expected_media_type
                    or response_receipt.status_code != 200
                    or not 1 <= response_receipt.body_size_bytes <= 5 * 1024 * 1024
                    or response_receipt.response_status != "http_response_policy_accepted"
                ):
                    raise ProviderAcquisitionAuditError("ACQUISITION_RESPONSE_RECEIPT_MISMATCH")
                artifact_sha256 = response_receipt.body_sha256
                artifact_size_bytes = response_receipt.body_size_bytes
            elif response_receipt is not None:
                raise ProviderAcquisitionAuditError("ACQUISITION_FAILURE_RECEIPT_DENIED")
            try:
                event = ProviderAcquisitionAuditEvent(
                    sequence=len(self._events) + 1,
                    request_id=reservation._request_id,
                    idempotency_key=reservation._idempotency_key,
                    provider_id=auth.provider_id,
                    endpoint_id=auth.endpoint_id,
                    endpoint_revision=auth.endpoint_revision,
                    endpoint_identity_sha256=auth.endpoint_identity_sha256,
                    endpoint_trust_revision=auth.endpoint_trust_revision,
                    evidence_id=auth.evidence_id,
                    evidence_revision=auth.evidence_revision,
                    evidence_sha256=auth.evidence_sha256,
                    evidence_trust_revision=auth.evidence_trust_revision,
                    locator_sha256=auth.locator_sha256,
                    request_plan_sha256=auth.request_plan_sha256,
                    outcome=outcome,
                    event_timestamp=event_timestamp,
                    response_status=response_status,
                    artifact_sha256=artifact_sha256,
                    artifact_size_bytes=artifact_size_bytes,
                )
            except (TypeError, ValueError):
                raise
            self._events.append(event)
            return event

    def release(self, reservation: ProviderAcquisitionAuditReservation) -> None:
        with self._lock:
            token = getattr(reservation, "_token", None)
            if (
                not isinstance(reservation, ProviderAcquisitionAuditReservation)
                or reservation.completed
                or self._reservations.get(token) is not reservation
            ):
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_RESERVATION_INVALID")
            self._reservations.pop(token)
            reservation._completed = True
            # Keep the idempotency key consumed: a released/aborted request
            # cannot be replayed under the same key.
            self._idempotency[reservation._idempotency_key] = "released"

    def ensure_capacity(self) -> None:
        with self._lock:
            if len(self._events) + len(self._reservations) >= self._capacity:
                raise ProviderAcquisitionAuditError("ACQUISITION_AUDIT_CAPACITY_EXHAUSTED")
