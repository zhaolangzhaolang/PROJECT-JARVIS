"""Core-owned construction of bounded, routed inference envelopes.

This module creates request metadata only. It does not call adapters, resolve
credentials, transmit prompts, or authorize model-proposed actions.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re

from .provider_inference import InferenceRequest, _parse_timestamp
from .provider_registry import ProviderRegistry
from .provider_routing import ModelRouteRequest, RouteDecision, select_provider


_SCHEMA_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_ALLOWED_SOURCES = frozenset({"user", "assistant_history", "retrieved_context"})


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


def build_inference_envelope(
    *,
    registry: ProviderRegistry,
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
    """Select from a stable registry snapshot and construct a bounded request."""
    if not isinstance(registry, ProviderRegistry):
        raise TypeError("registry must be a ProviderRegistry")
    if not isinstance(route_request, ModelRouteRequest):
        raise TypeError("route_request must be a ModelRouteRequest")
    if not isinstance(messages, tuple) or not messages:
        raise ValueError("messages must be a non-empty tuple")
    if len(messages) > max_messages or type(max_messages) is not int or max_messages < 1:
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

    input_bytes = sum(len(message.content.encode("utf-8")) for message in messages)
    if input_bytes > max_input_bytes:
        raise ValueError("INPUT_BYTE_LIMIT_EXCEEDED")

    snapshot = registry.snapshot()
    route = select_provider(snapshot.providers, route_request)
    request = InferenceRequest(
        request_id=request_id,
        provider_id=route.provider_id,
        model_id=route.model_id,
        deadline=deadline,
        max_output_bytes=max_output_bytes,
    )
    return CoreInferenceEnvelope(
        request=request,
        route=route,
        schema_id=schema_id,
        data_classification=route_request.data_classification.value,
        messages=messages,
        input_bytes=input_bytes,
        registry_revision=snapshot.revision,
    )
