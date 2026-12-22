"""Core-owned construction and authentication of bounded inference envelopes.

Classification is conservative: all current untrusted message sources are PRIVATE.
No caller-provided classification value is accepted as authority.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import hmac
import json
import re
import secrets

from .provider_inference import InferenceMessage, InferenceRequest, _parse_timestamp
from .provider_registry import ProviderRegistry
from .provider_routing import (
    DataClassification, ModelRouteRequest, RouteDecision, select_provider,
)


_SCHEMA_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_ALLOWED_SOURCES = frozenset({"user", "assistant_history", "retrieved_context"})
_ENVELOPE_VERSION = 1


@dataclass(frozen=True, slots=True)
class UntrustedInferenceMessage:
    source: str
    content: str

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or self.source not in _ALLOWED_SOURCES:
            raise ValueError("INVALID_MESSAGE_SOURCE")
        if not isinstance(self.content, str):
            raise ValueError("MESSAGE_CONTENT_MUST_BE_TEXT")


@dataclass(frozen=True, slots=True)
class CoreInferenceEnvelope:
    request: InferenceRequest
    route: RouteDecision
    schema_id: str
    data_classification: str
    messages: tuple[UntrustedInferenceMessage, ...]
    input_bytes: int
    registry_revision: int
    auth_tag: bytes = b""


class InferenceEnvelopeAuthority:
    """Process-local HMAC authority; not a sandbox against code inside Core."""

    def __init__(self) -> None:
        self.__key = secrets.token_bytes(32)

    @staticmethod
    def _canonical(envelope: CoreInferenceEnvelope) -> bytes:
        request = envelope.request
        route = envelope.route
        payload = {
            "version": _ENVELOPE_VERSION,
            "request": {
                "request_id": request.request_id,
                "provider_id": request.provider_id,
                "model_id": request.model_id,
                "deadline": request.deadline,
                "max_output_bytes": request.max_output_bytes,
                "messages": [
                    {"source": item.source, "content": item.content}
                    for item in request.messages
                ],
            },
            "route": {
                "provider_id": route.provider_id,
                "model_id": route.model_id,
                "reason_code": route.reason_code,
                "config_revision": route.config_revision,
            },
            "schema_id": envelope.schema_id,
            "data_classification": envelope.data_classification,
            "messages": [
                {"source": item.source, "content": item.content}
                for item in envelope.messages
            ],
            "input_bytes": envelope.input_bytes,
            "registry_revision": envelope.registry_revision,
        }
        try:
            return json.dumps(
                payload, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeError):
            raise ValueError("ENVELOPE_CANONICALIZATION_FAILED") from None

    def _seal(self, envelope: CoreInferenceEnvelope) -> CoreInferenceEnvelope:
        tag = hmac.new(self.__key, self._canonical(envelope), hashlib.sha256).digest()
        return replace(envelope, auth_tag=tag)

    def canonical_bytes(self, envelope: CoreInferenceEnvelope) -> bytes:
        """Return the canonical signed envelope bytes for Core-owned preview hashing."""
        if not self.verify(envelope):
            raise ValueError("INFERENCE_ENVELOPE_AUTHENTICITY_FAILED")
        return self._canonical(envelope)

    def verify(self, envelope: CoreInferenceEnvelope) -> bool:
        if not isinstance(envelope, CoreInferenceEnvelope) or type(envelope.auth_tag) is not bytes:
            return False
        if len(envelope.auth_tag) != hashlib.sha256().digest_size:
            return False
        try:
            expected = hmac.new(
                self.__key, self._canonical(envelope), hashlib.sha256
            ).digest()
        except (AttributeError, TypeError, ValueError):
            return False
        return hmac.compare_digest(expected, envelope.auth_tag)


def build_inference_envelope(
    *,
    registry: ProviderRegistry,
    authority: InferenceEnvelopeAuthority,
    route_request: ModelRouteRequest,
    request_id: str,
    deadline: str,
    max_output_bytes: int,
    schema_id: str,
    messages: tuple[UntrustedInferenceMessage, ...],
    now: str,
    max_input_bytes: int = 32_768,
    max_messages: int = 64,
) -> CoreInferenceEnvelope:
    """Build and authenticate a bounded envelope using Core's safe classification."""
    if not isinstance(registry, ProviderRegistry):
        raise TypeError("registry must be a ProviderRegistry")
    if not isinstance(authority, InferenceEnvelopeAuthority):
        raise TypeError("authority must be an InferenceEnvelopeAuthority")
    if not isinstance(route_request, ModelRouteRequest):
        raise TypeError("route_request must be a ModelRouteRequest")
    if not isinstance(messages, tuple) or not messages:
        raise ValueError("messages must be a non-empty tuple")
    if type(max_messages) is not int or not 1 <= max_messages <= 256 or len(messages) > max_messages:
        raise ValueError("MESSAGE_COUNT_LIMIT_EXCEEDED")
    if type(max_input_bytes) is not int or not 1 <= max_input_bytes <= 1_048_576:
        raise ValueError("INVALID_INPUT_BYTE_LIMIT")
    if not isinstance(schema_id, str) or not _SCHEMA_RE.fullmatch(schema_id):
        raise ValueError("INVALID_SCHEMA_ID")
    if any(not isinstance(message, UntrustedInferenceMessage) for message in messages):
        raise TypeError("messages must contain UntrustedInferenceMessage records")

    deadline_at = _parse_timestamp(deadline, "deadline")
    now_at = _parse_timestamp(now, "now")
    if deadline_at <= now_at:
        raise ValueError("DEADLINE_NOT_IN_FUTURE")
    if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= 1_048_576:
        raise ValueError("INVALID_OUTPUT_BYTE_LIMIT")

    input_bytes = sum(len(message.content.encode("utf-8")) for message in messages)
    if input_bytes > max_input_bytes:
        raise ValueError("INPUT_BYTE_LIMIT_EXCEEDED")

    # All currently accepted inputs are untrusted/private. A caller's
    # ModelRouteRequest.data_classification is intentionally not authoritative.
    classification = (
        DataClassification.LOCAL_ONLY
        if route_request.data_classification is DataClassification.LOCAL_ONLY
        else DataClassification.PRIVATE
    )
    safe_route_request = ModelRouteRequest(
        model_id=route_request.model_id,
        modality=route_request.modality,
        required_capabilities=route_request.required_capabilities,
        data_classification=classification,
        preferred_provider_ids=route_request.preferred_provider_ids,
    )
    snapshot = registry.snapshot()
    route = select_provider(snapshot.providers, safe_route_request)
    request = InferenceRequest(
        request_id=request_id,
        provider_id=route.provider_id,
        model_id=route.model_id,
        deadline=deadline,
        max_output_bytes=max_output_bytes,
        messages=tuple(
            InferenceMessage(source=item.source, content=item.content)
            for item in messages
        ),
    )
    unsigned = CoreInferenceEnvelope(
        request=request,
        route=route,
        schema_id=schema_id,
        data_classification=classification.value,
        messages=messages,
        input_bytes=input_bytes,
        registry_revision=snapshot.revision,
    )
    return authority._seal(unsigned)
