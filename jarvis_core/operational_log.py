"""Bounded, privacy-conscious operational event serialization.

This module formats diagnostic events only. It does not create handlers, write files,
or replace the append-only security audit repository in event_log.py.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping


class OperationalLogError(ValueError):
    """An operational event does not satisfy the logging contract."""


_EVENT_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,79}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_CORRELATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_COMPONENT_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,39}$")
_LEVELS = frozenset({"debug", "info", "warning", "error", "critical"})
_DETAIL_FIELDS = frozenset({
    "operation", "outcome", "error_code", "state", "check_name", "duration_ms",
})
_STRING_LIMITS = {
    "operation": 64, "outcome": 32, "error_code": 64,
    "state": 32, "check_name": 64,
}
_SENSITIVE_KEYS = frozenset({
    "authorization", "cookie", "credential", "password", "passwd",
    "private_key", "secret", "token", "api_key", "access_token",
    "refresh_token", "user_input", "prompt", "body", "content", "path",
})


def _validate_timestamp(value: datetime | str) -> str:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and len(value) <= 40:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise OperationalLogError("timestamp must be valid ISO-8601") from exc
    else:
        raise OperationalLogError("timestamp must be a datetime or bounded ISO-8601 string")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise OperationalLogError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_operational_event(
    event: str,
    *,
    component: str,
    level: str = "info",
    correlation_id: str,
    details: Mapping[str, Any] | None = None,
    timestamp: datetime | str | None = None,
) -> dict[str, Any]:
    """Build a JSON-safe event using only bounded, non-freeform diagnostic fields."""
    if not isinstance(event, str) or not _EVENT_RE.fullmatch(event):
        raise OperationalLogError("event name is invalid")
    if not isinstance(component, str) or not _COMPONENT_RE.fullmatch(component):
        raise OperationalLogError("component name is invalid")
    if not isinstance(level, str) or level not in _LEVELS:
        raise OperationalLogError("severity level is invalid")
    if not isinstance(correlation_id, str) or not _CORRELATION_RE.fullmatch(correlation_id):
        raise OperationalLogError("correlation_id is invalid")
    if details is None:
        details = {}
    if not isinstance(details, Mapping):
        raise OperationalLogError("details must be a mapping")
    if len(details) > len(_DETAIL_FIELDS):
        raise OperationalLogError("too many detail fields")

    clean_details: dict[str, Any] = {}
    for key, value in details.items():
        if not isinstance(key, str):
            raise OperationalLogError("detail field names must be strings")
        normalized = key.casefold()
        if normalized in _SENSITIVE_KEYS or any(
            marker in normalized for marker in ("secret", "password", "token", "credential", "private")
        ):
            raise OperationalLogError("sensitive detail field is forbidden")
        if key not in _DETAIL_FIELDS:
            raise OperationalLogError("unknown detail field")
        if key == "duration_ms":
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 86_400_000:
                raise OperationalLogError("duration_ms must be an integer within bounds")
        else:
            limit = _STRING_LIMITS[key]
            if not isinstance(value, str) or not value or len(value) > limit or not _TOKEN_RE.fullmatch(value):
                raise OperationalLogError(f"{key} must be a bounded identifier")
        clean_details[key] = value

    event_record = {
        "timestamp": _validate_timestamp(timestamp or datetime.now(timezone.utc)),
        "level": level,
        "event": event,
        "component": component,
        "correlation_id": correlation_id,
        "details": clean_details,
    }
    # Enforce a final envelope cap as a defence against future schema expansion.
    encoded = json.dumps(event_record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > 2048:
        raise OperationalLogError("serialized event exceeds 2048 bytes")
    return event_record


def serialize_operational_event(event_record: Mapping[str, Any]) -> str:
    """Serialize a validated event envelope; callers own any eventual output sink."""
    if not isinstance(event_record, Mapping) or set(event_record) != {
        "timestamp", "level", "event", "component", "correlation_id", "details",
    }:
        raise OperationalLogError("event envelope fields do not match the contract")
    # Revalidate by rebuilding, so caller mutation cannot bypass the contract.
    validated = build_operational_event(
        event_record["event"],
        component=event_record["component"],
        level=event_record["level"],
        correlation_id=event_record["correlation_id"],
        details=event_record["details"],
        timestamp=event_record["timestamp"],
    )
    return json.dumps(validated, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
