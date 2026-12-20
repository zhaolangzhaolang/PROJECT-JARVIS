"""Core-owned synchronous orchestration for the offline inference boundary.

The orchestrator selects one provider, builds a bounded request, invokes only
that provider's injected adapter once, and validates its untrusted response.
It has no retry/fallback, credential, approval, capability, persistence, or
tool-execution behavior.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .inference_request_builder import (
    CoreInferenceEnvelope,
    InferenceEnvelopeAuthority,
    UntrustedInferenceMessage,
    build_inference_envelope,
)
from .provider_inference import InferenceResponse, ProviderAdapter
from .provider_registry import ProviderRegistry
from .provider_routing import ModelRouteRequest
from .structured_response_validator import (
    StructuredResponseSchema,
    ValidatedStructuredResponse,
    validate_structured_response,
)


class InferenceOrchestrationError(RuntimeError):
    """A provider invocation failed without exposing provider exception text."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class CoreInferenceResult:
    """Core-validated result plus immutable routing/request metadata."""

    envelope: CoreInferenceEnvelope
    validated_response: ValidatedStructuredResponse


def orchestrate_inference(
    *,
    registry: ProviderRegistry,
    authority: InferenceEnvelopeAuthority,
    adapters: Mapping[str, ProviderAdapter],
    route_request: ModelRouteRequest,
    request_id: str,
    deadline: str,
    max_output_bytes: int,
    schema: StructuredResponseSchema,
    messages: tuple[UntrustedInferenceMessage, ...],
    now: str,
    received_at: str,
    max_input_bytes: int = 32_768,
    max_messages: int = 64,
) -> CoreInferenceResult:
    """Run exactly one selected adapter and return only Core-validated data.

    Routing and request construction errors occur before adapter lookup/call.
    No alternate provider is attempted if the selected adapter is unavailable
    or invocation/validation fails.
    """
    if not isinstance(authority, InferenceEnvelopeAuthority):
        raise TypeError("authority must be an InferenceEnvelopeAuthority")
    if not isinstance(adapters, Mapping):
        raise TypeError("adapters must be a provider-id mapping")
    if not isinstance(schema, StructuredResponseSchema):
        raise TypeError("schema must be a StructuredResponseSchema")

    envelope = build_inference_envelope(
        registry=registry,
        authority=authority,
        route_request=route_request,
        request_id=request_id,
        deadline=deadline,
        max_output_bytes=max_output_bytes,
        schema_id=schema.schema_id,
        messages=messages,
        now=now,
        max_input_bytes=max_input_bytes,
        max_messages=max_messages,
    )

    if not authority.verify(envelope):
        raise InferenceOrchestrationError("INFERENCE_ENVELOPE_AUTHENTICITY_FAILED")

    # Resolve only the Core-selected adapter. No adapter registry is passed to it.
    adapter = adapters.get(envelope.route.provider_id)
    if adapter is None:
        raise InferenceOrchestrationError("SELECTED_PROVIDER_ADAPTER_UNAVAILABLE")
    invoke = getattr(adapter, "invoke", None)
    if not callable(invoke):
        raise InferenceOrchestrationError("SELECTED_PROVIDER_ADAPTER_INVALID")

    try:
        response = invoke(envelope.request)
    except Exception:
        # Provider exception messages may contain secrets or prompt material.
        raise InferenceOrchestrationError("PROVIDER_INVOCATION_FAILED") from None

    validated = validate_structured_response(
        envelope,
        response,
        schema,
        authority=authority,
        received_at=received_at,
    )
    return CoreInferenceResult(
        envelope=envelope,
        validated_response=validated,
    )
