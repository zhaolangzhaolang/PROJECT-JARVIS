"""Core-side validation for structured model responses.

The validator accepts data only. It never interprets a response as authority,
executes tool proposals, grants capabilities, or changes approval state.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Mapping

from .inference_request_builder import CoreInferenceEnvelope, InferenceEnvelopeAuthority
from .provider_inference import InferenceResponse, validate_response


_FORBIDDEN_AUTHORITY_KEYS = frozenset({
    "tool_calls", "tool_call", "capability", "capabilities",
    "approval", "approved", "permissions", "permission",
    "execute", "execution", "system_prompt", "developer_prompt",
})
_ALLOWED_FIELD_TYPES = frozenset({"string", "integer", "number", "boolean", "object", "array", "null"})


class StructuredResponseError(ValueError):
    """Raised when model data fails the Core's structured response contract."""


@dataclass(frozen=True, slots=True)
class ResponseField:
    name: str
    value_type: str
    required: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or len(self.name) > 64:
            raise ValueError("INVALID_SCHEMA_FIELD_NAME")
        if self.value_type not in _ALLOWED_FIELD_TYPES:
            raise ValueError("INVALID_SCHEMA_FIELD_TYPE")
        if type(self.required) is not bool:
            raise ValueError("INVALID_SCHEMA_REQUIRED_FLAG")


@dataclass(frozen=True, slots=True)
class StructuredResponseSchema:
    schema_id: str
    fields: tuple[ResponseField, ...]
    allow_additional_fields: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.schema_id, str) or not self.schema_id:
            raise ValueError("INVALID_SCHEMA_ID")
        if not isinstance(self.fields, tuple) or not self.fields:
            raise ValueError("SCHEMA_FIELDS_REQUIRED")
        if any(not isinstance(field, ResponseField) for field in self.fields):
            raise TypeError("SCHEMA_FIELDS_MUST_BE_RESPONSE_FIELDS")
        names = [field.name for field in self.fields]
        if len(set(names)) != len(names):
            raise ValueError("DUPLICATE_SCHEMA_FIELD")
        if type(self.allow_additional_fields) is not bool:
            raise ValueError("INVALID_ADDITIONAL_FIELDS_FLAG")


@dataclass(frozen=True, slots=True)
class ValidatedStructuredResponse:
    request_id: str
    provider_id: str
    model_id: str
    schema_id: str
    data: Mapping[str, Any]
    output_bytes: int
    finish_reason: str


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StructuredResponseError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _reject_nonstandard_constant(value: str) -> None:
    raise StructuredResponseError("NONSTANDARD_JSON_CONSTANT")


def _freeze_json(value: Any) -> Any:
    from types import MappingProxyType
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze_json(child) for key, child in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json(child) for child in value)
    return value


def _json_type_matches(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return type(value) is bool
    if expected == "integer":
        return type(value) is int
    if expected == "number":
        return type(value) in (int, float) and type(value) is not bool
    if expected == "string":
        return isinstance(value, str)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    return False


def validate_structured_response(
    envelope: CoreInferenceEnvelope,
    response: InferenceResponse,
    schema: StructuredResponseSchema,
    *,
    authority: InferenceEnvelopeAuthority,
    received_at: str,
    max_json_depth: int = 16,
) -> ValidatedStructuredResponse:
    """Validate response envelope and a strict JSON object schema."""
    if not isinstance(envelope, CoreInferenceEnvelope):
        raise TypeError("envelope must be a CoreInferenceEnvelope")
    if not isinstance(schema, StructuredResponseSchema):
        raise TypeError("schema must be a StructuredResponseSchema")
    if not isinstance(authority, InferenceEnvelopeAuthority) or not authority.verify(envelope):
        raise StructuredResponseError("INFERENCE_ENVELOPE_AUTHENTICITY_FAILED")
    if schema.schema_id != envelope.schema_id:
        raise StructuredResponseError("SCHEMA_ID_MISMATCH")
    if type(max_json_depth) is not int or not 1 <= max_json_depth <= 64:
        raise ValueError("INVALID_JSON_DEPTH_LIMIT")

    try:
        validate_response(envelope.request, response, received_at=received_at)
    except ValueError as exc:
        raise StructuredResponseError(f"INFERENCE_RESPONSE_REJECTED:{exc}") from exc
    if response.finish_reason != "stop":
        raise StructuredResponseError("STRUCTURED_RESPONSE_NOT_COMPLETE")

    try:
        data = json.loads(
            response.content,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
        )
    except StructuredResponseError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise StructuredResponseError("INVALID_JSON_RESPONSE") from exc
    if not isinstance(data, dict):
        raise StructuredResponseError("JSON_ROOT_MUST_BE_OBJECT")

    def check_depth(value: Any, depth: int) -> None:
        if depth > max_json_depth:
            raise StructuredResponseError("JSON_DEPTH_LIMIT_EXCEEDED")
        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str):
                    raise StructuredResponseError("JSON_OBJECT_KEY_MUST_BE_TEXT")
                if key.lower() in _FORBIDDEN_AUTHORITY_KEYS:
                    raise StructuredResponseError("MODEL_AUTHORITY_FIELD_REJECTED")
                check_depth(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                check_depth(child, depth + 1)

    check_depth(data, 1)
    field_map = {field.name: field for field in schema.fields}
    missing = [field.name for field in schema.fields if field.required and field.name not in data]
    if missing:
        raise StructuredResponseError("REQUIRED_FIELD_MISSING")
    if not schema.allow_additional_fields and set(data) - set(field_map):
        raise StructuredResponseError("UNDECLARED_FIELD_REJECTED")
    for name, value in data.items():
        field = field_map.get(name)
        if field is not None and not _json_type_matches(value, field.value_type):
            raise StructuredResponseError("FIELD_TYPE_MISMATCH")

    from types import MappingProxyType
    return ValidatedStructuredResponse(
        request_id=response.request_id,
        provider_id=response.provider_id,
        model_id=response.model_id,
        schema_id=schema.schema_id,
        data=_freeze_json(data),
        output_bytes=len(response.content.encode("utf-8")),
        finish_reason=response.finish_reason,
    )
