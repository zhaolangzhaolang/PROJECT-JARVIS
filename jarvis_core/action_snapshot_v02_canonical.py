"""Strict canonical JSON primitives for versioned Action Snapshot payloads.

This module grants no authority and performs no persistence or execution.
The V0.2 schema-specific validator is intentionally a separate layer.
"""
from __future__ import annotations

import hashlib
import json
import unicodedata
from collections.abc import Mapping
from typing import Any

from jarvis_core.validation import CoreValidationError

MAX_SNAPSHOT_BYTES = 256 * 1024
_V02_DOMAIN = b"jarvis.action-snapshot.v0.2\n"


def _validate_value(value: Any, *, depth: int = 0) -> None:
    if depth > 32:
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Canonical payload is too deeply nested.")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if not -(2**63) <= value < 2**63:
            raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Integer is outside the supported range.")
        return
    if isinstance(value, float):
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Floating-point values are not permitted.")
    if isinstance(value, str):
        if unicodedata.normalize("NFC", value) != value:
            raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Strings must use Unicode NFC normalization.")
        try:
            encoded = value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "String contains invalid Unicode.") from exc
        if len(encoded) > MAX_SNAPSHOT_BYTES:
            raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "String exceeds the canonical size limit.")
        return
    if isinstance(value, (list, tuple)):
        if len(value) > 4096:
            raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Array exceeds the canonical item limit.")
        for item in value:
            _validate_value(item, depth=depth + 1)
        return
    if isinstance(value, Mapping):
        if len(value) > 4096:
            raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Object exceeds the canonical field limit.")
        for key, item in value.items():
            if not isinstance(key, str):
                raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Object keys must be strings.")
            _validate_value(key, depth=depth + 1)
            _validate_value(item, depth=depth + 1)
        return
    raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Unsupported canonical JSON value type.")


def canonical_snapshot_v02_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a prevalidated V0.2 payload deterministically using UTF-8 JSON."""
    if not isinstance(payload, Mapping):
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Snapshot payload must be an object.")
    _validate_value(payload)
    if payload.get("schema_version") != "0.2":
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Expected Action Snapshot schema 0.2.")
    try:
        encoded = json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Snapshot payload cannot be canonically encoded.") from exc
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Snapshot payload exceeds the size limit.")
    return encoded


def parse_canonical_snapshot_v02(raw: bytes) -> dict[str, Any]:
    """Parse UTF-8 JSON while rejecting duplicate keys and non-finite numbers."""
    if not isinstance(raw, bytes) or len(raw) > MAX_SNAPSHOT_BYTES:
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Snapshot bytes are invalid or oversized.")
    def pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Duplicate JSON object key.")
            result[key] = value
        return result
    def reject_constant(_: str) -> None:
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Non-finite JSON numbers are not permitted.")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=pairs_no_duplicates,
                           parse_constant=reject_constant)
    except CoreValidationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Snapshot JSON is malformed.") from exc
    if not isinstance(value, dict):
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Snapshot JSON root must be an object.")
    _validate_value(value)
    if canonical_snapshot_v02_bytes(value) != raw:
        raise CoreValidationError("ACTION_SNAPSHOT_CANONICAL_INVALID", "Snapshot JSON is not in canonical form.")
    return value


def action_snapshot_v02_digest(payload: Mapping[str, Any]) -> str:
    """Return the domain-separated SHA-256 integrity digest for a V0.2 payload."""
    encoded = canonical_snapshot_v02_bytes(payload)
    return "sha256:" + hashlib.sha256(_V02_DOMAIN + encoded).hexdigest()
