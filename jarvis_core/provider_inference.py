"""Bounded, fake-only inference contract; no network or provider SDKs."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol


class ProviderResponseError(ValueError):
    """Raised when an inference response violates its Core-issued contract."""


@dataclass(frozen=True, slots=True)
class InferenceMessage:
    """Bounded, explicitly sourced message content sent to a provider."""

    source: str
    content: str

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or self.source not in {"user", "assistant_history", "retrieved_context"}:
            raise ValueError("invalid inference message source")
        if not isinstance(self.content, str):
            raise ValueError("inference message content must be text")


@dataclass(frozen=True, slots=True)
class InferenceRequest:
    request_id: str
    provider_id: str
    model_id: str
    deadline: str
    max_output_bytes: int
    messages: tuple[InferenceMessage, ...] = ()

    def __post_init__(self) -> None:
        for name, value in (("request_id", self.request_id),
                            ("provider_id", self.provider_id),
                            ("model_id", self.model_id)):
            if not isinstance(value, str) or not value or len(value) > 128:
                raise ValueError(f"invalid {name}")
        _parse_timestamp(self.deadline, "deadline")
        if type(self.max_output_bytes) is not int or not 1 <= self.max_output_bytes <= 1_048_576:
            raise ValueError("max_output_bytes must be between 1 and 1048576")
        if not isinstance(self.messages, tuple) or len(self.messages) > 256:
            raise ValueError("messages must be a tuple containing at most 256 items")
        if any(not isinstance(item, InferenceMessage) for item in self.messages):
            raise TypeError("messages must contain InferenceMessage records")
        input_bytes = sum(len(item.content.encode("utf-8")) for item in self.messages)
        if input_bytes > 1_048_576:
            raise ValueError("inference messages exceed the 1048576-byte limit")


@dataclass(frozen=True, slots=True)
class InferenceResponse:
    request_id: str
    provider_id: str
    model_id: str
    content: str
    finish_reason: str
    started_at: str
    completed_at: str


class ProviderAdapter(Protocol):
    def invoke(self, request: InferenceRequest) -> InferenceResponse:
        """Return untrusted inference data; this interface grants no tool access."""
        ...


def _parse_timestamp(value: str, field: str) -> datetime:
    if not isinstance(value, str):
        raise ProviderResponseError(f"INVALID_{field.upper()}_TIMESTAMP")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProviderResponseError(f"INVALID_{field.upper()}_TIMESTAMP") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ProviderResponseError(f"TIMEZONE_REQUIRED_{field.upper()}")
    return parsed.astimezone(timezone.utc)


def validate_response(
    request: InferenceRequest,
    response: InferenceResponse,
    *,
    received_at: str,
) -> InferenceResponse:
    """Validate correlation, timing and byte bounds; content remains untrusted."""
    if not isinstance(response, InferenceResponse):
        raise ProviderResponseError("INVALID_RESPONSE_TYPE")
    if (response.request_id, response.provider_id, response.model_id) != (
        request.request_id, request.provider_id, request.model_id
    ):
        raise ProviderResponseError("RESPONSE_CORRELATION_MISMATCH")
    if not isinstance(response.content, str):
        raise ProviderResponseError("INVALID_RESPONSE_CONTENT")
    if response.finish_reason not in {"stop", "length", "content_filter"}:
        raise ProviderResponseError("INVALID_FINISH_REASON")
    deadline = _parse_timestamp(request.deadline, "deadline")
    started = _parse_timestamp(response.started_at, "started_at")
    completed = _parse_timestamp(response.completed_at, "completed_at")
    received = _parse_timestamp(received_at, "received_at")
    if started > completed:
        raise ProviderResponseError("RESPONSE_TIME_ORDER_INVALID")
    if completed > deadline or received > deadline:
        raise ProviderResponseError("PROVIDER_DEADLINE_EXCEEDED")
    if len(response.content.encode("utf-8")) > request.max_output_bytes:
        raise ProviderResponseError("RESPONSE_OUTPUT_TOO_LARGE")
    return response


class FakeProviderAdapter:
    """Deterministic fixture adapter. It never performs I/O or executes tools."""

    def __init__(self, response: InferenceResponse):
        if not isinstance(response, InferenceResponse):
            raise TypeError("response must be an InferenceResponse")
        self._response = response
        self.calls = 0
        self.last_request: InferenceRequest | None = None

    def invoke(self, request: InferenceRequest) -> InferenceResponse:
        if not isinstance(request, InferenceRequest):
            raise TypeError("request must be an InferenceRequest")
        self.calls += 1
        self.last_request = request
        return self._response
