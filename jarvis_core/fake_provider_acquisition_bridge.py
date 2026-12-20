"""Test-only bridge from durable acquisition intent to a fixture response.

Only the exact built-in fake transport is accepted. This module performs no
DNS, sockets, TLS, HTTP client, source retrieval or network I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from jarvis_core.provider_acquisition_audit import (
    ProviderAcquisitionAuthorization, _request_plan_digest,
)
from jarvis_core.provider_acquisition_store import (
    ProviderAcquisitionIntent, ProviderAcquisitionReceipt,
    ProviderAcquisitionStoreError, SQLiteProviderAcquisitionStore,
)
from jarvis_core.provider_http_request_plan import ProviderHttpRequestPlan
from jarvis_core.provider_http_response import (
    ProviderHttpResponseReceipt, ProviderTransportResponse,
    validate_provider_http_response,
)


class FakeProviderAcquisitionBridgeError(RuntimeError):
    """Stable, non-sensitive fake acquisition bridge failure."""


class FakeProviderSourceTransport:
    """Single-use fixture transport; returns bytes already supplied by the test."""

    __slots__ = ("_response", "_used", "_call_count", "_raise_on_exchange")

    def __init__(self, response: ProviderTransportResponse, *, raise_on_exchange: bool = False):
        if type(response) is not ProviderTransportResponse:
            raise FakeProviderAcquisitionBridgeError("FAKE_RESPONSE_TYPE_INVALID")
        self._response = response
        self._used = False
        self._call_count = 0
        if type(raise_on_exchange) is not bool:
            raise FakeProviderAcquisitionBridgeError("FAKE_TRANSPORT_CONFIGURATION_INVALID")
        self._raise_on_exchange = raise_on_exchange

    @property
    def call_count(self) -> int:
        return self._call_count

    def exchange(self, plan: ProviderHttpRequestPlan) -> ProviderTransportResponse:
        if type(plan) is not ProviderHttpRequestPlan:
            raise FakeProviderAcquisitionBridgeError("FAKE_REQUEST_PLAN_INVALID")
        if self._used:
            raise FakeProviderAcquisitionBridgeError("FAKE_TRANSPORT_SINGLE_USE")
        self._used = True
        self._call_count += 1
        if self._raise_on_exchange:
            raise RuntimeError("fake fixture transport failure")
        return self._response


@dataclass(frozen=True, slots=True)
class FakeProviderSourceAcquisitionResult:
    receipt: ProviderHttpResponseReceipt
    source_bytes: bytes


class FakeProviderSourceAcquisitionBridge:
    """Durable reserve -> one fake exchange -> validate -> durable terminal commit."""

    def __init__(
        self,
        store: SQLiteProviderAcquisitionStore,
        *,
        clock: Callable[[], str],
    ) -> None:
        if type(store) is not SQLiteProviderAcquisitionStore or not callable(clock):
            raise FakeProviderAcquisitionBridgeError("BRIDGE_DEPENDENCY_INVALID")
        self._store = store
        self._clock = clock

    def acquire(
        self,
        authorization: ProviderAcquisitionAuthorization,
        plan: ProviderHttpRequestPlan,
        transport: FakeProviderSourceTransport,
        *,
        request_id: str,
        idempotency_key: str,
    ) -> FakeProviderSourceAcquisitionResult:
        if (
            type(authorization) is not ProviderAcquisitionAuthorization
            or type(plan) is not ProviderHttpRequestPlan
            or type(transport) is not FakeProviderSourceTransport
        ):
            raise FakeProviderAcquisitionBridgeError("FAKE_BRIDGE_INPUT_INVALID")
        if (
            plan.provider_id != authorization.provider_id
            or plan.endpoint_id != authorization.endpoint_id
            or plan.endpoint_revision != authorization.endpoint_revision
            or plan.endpoint_identity_sha256 != authorization.endpoint_identity_sha256
            or plan.locator_sha256 != authorization.locator_sha256
            or plan.method != authorization.method
            or _request_plan_digest(plan) != authorization.request_plan_sha256
        ):
            raise FakeProviderAcquisitionBridgeError("AUTHORIZATION_PLAN_MISMATCH")

        created_at = self._clock()
        intent = ProviderAcquisitionIntent(
            request_id=request_id,
            idempotency_key=idempotency_key,
            provider_id=authorization.provider_id,
            endpoint_id=authorization.endpoint_id,
            endpoint_revision=authorization.endpoint_revision,
            endpoint_identity_digest="sha256:" + authorization.endpoint_identity_sha256,
            endpoint_trust_revision=authorization.endpoint_trust_revision,
            evidence_id=authorization.evidence_id,
            evidence_revision=authorization.evidence_revision,
            evidence_digest="sha256:" + authorization.evidence_sha256,
            evidence_trust_revision=authorization.evidence_trust_revision,
            source_locator_digest="sha256:" + authorization.locator_sha256,
            request_plan_digest="sha256:" + authorization.request_plan_sha256,
            expected_source_sha256=authorization.expected_source_sha256,
            expected_media_type=authorization.expected_media_type,
            method=authorization.method,
            created_at=created_at,
        )
        try:
            # reserve() returns only after the intent and audit event commit.
            self._store.reserve(intent)
        except ProviderAcquisitionStoreError:
            raise FakeProviderAcquisitionBridgeError("DURABLE_RESERVATION_FAILED") from None

        try:
            response = transport.exchange(plan)
        except Exception:
            try:
                self._store.finish(
                    request_id, status="failed",
                    outcome_code="transport_failed", finished_at=self._clock(),
                )
            except ProviderAcquisitionStoreError:
                raise FakeProviderAcquisitionBridgeError("ACQUISITION_OUTCOME_UNCERTAIN") from None
            raise FakeProviderAcquisitionBridgeError("FAKE_TRANSPORT_FAILED") from None

        try:
            receipt = validate_provider_http_response(
                plan, response,
                expected_media_type=authorization.expected_media_type,
                expected_sha256=authorization.expected_source_sha256,
            )
        except (TypeError, ValueError):
            try:
                self._store.finish(
                    request_id, status="failed",
                    outcome_code="response_rejected", finished_at=self._clock(),
                )
            except ProviderAcquisitionStoreError:
                raise FakeProviderAcquisitionBridgeError("ACQUISITION_OUTCOME_UNCERTAIN") from None
            raise FakeProviderAcquisitionBridgeError("FAKE_RESPONSE_REJECTED") from None

        durable_receipt = ProviderAcquisitionReceipt(
            request_id=request_id,
            provider_id=receipt.provider_id,
            endpoint_id=receipt.endpoint_id,
            endpoint_revision=receipt.endpoint_revision,
            endpoint_identity_digest="sha256:" + receipt.endpoint_identity_sha256,
            source_locator_digest="sha256:" + receipt.locator_sha256,
            request_plan_digest="sha256:" + authorization.request_plan_sha256,
            artifact_sha256=receipt.body_sha256,
            media_type=receipt.media_type,
            byte_size=receipt.body_size_bytes,
        )
        try:
            self._store.complete(durable_receipt, finished_at=self._clock())
        except ProviderAcquisitionStoreError:
            # Do not retry. The reservation remains unresolved for explicit recovery.
            raise FakeProviderAcquisitionBridgeError("ACQUISITION_OUTCOME_UNCERTAIN") from None
        return FakeProviderSourceAcquisitionResult(receipt=receipt, source_bytes=response.body)
