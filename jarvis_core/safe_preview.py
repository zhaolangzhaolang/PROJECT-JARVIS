"""Ephemeral, inert safe preview for the fixture-only echo operation.

This module does not persist previews, create approvals, issue capabilities,
enqueue work, dispatch, render markup, or execute the fixture operation.
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from jarvis_core.action_snapshot import ActionSnapshot, verify_action_snapshot
from jarvis_core.canonical_action_input import (
    CanonicalActionInput, sha256_digest, verify_canonical_action_input,
)
from jarvis_core.validation import CoreValidationError


_FIXTURE_OPERATION = "jarvis.test.echo"
_FIXTURE_SKILL_VERSION = "0.1"
_FIXTURE_TARGET = "dry-run://echo"
_OPERATION_LABEL = "Display test message (no external effect)"
_TARGET_LABEL = "In-memory test sink"
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:api[_ -]?key|password|passwd|secret|token|bearer)\b\s*[:=]"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{16,}"),
)
_BIDI_CONTROLS = {
    0x061C, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
}


@dataclass(frozen=True)
class SafePreviewProjection:
    """Minimal immutable display projection; never an approval authority."""
    schema_version: str
    operation_id: str
    operation_label: str
    target_id: str
    target_label: str
    task_id: str
    step_id: str
    session_id: str
    skill_id: str
    skill_version: str
    manifest_digest: str
    snapshot_digest: str
    parameters_digest: str
    data_scope_digest: str
    privacy: str
    risk_level: str
    reversibility: str
    policy_decision: str
    message: str
    message_utf8_bytes: int
    preview_digest: str

    def payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "operation_id": self.operation_id,
            "operation_label": self.operation_label,
            "target_id": self.target_id,
            "target_label": self.target_label,
            "task_id": self.task_id,
            "step_id": self.step_id,
            "session_id": self.session_id,
            "skill_id": self.skill_id,
            "skill_version": self.skill_version,
            "manifest_digest": self.manifest_digest,
            "snapshot_digest": self.snapshot_digest,
            "parameters_digest": self.parameters_digest,
            "data_scope_digest": self.data_scope_digest,
            "privacy": self.privacy,
            "risk_level": self.risk_level,
            "reversibility": self.reversibility,
            "policy_decision": self.policy_decision,
            "message": self.message,
            "message_utf8_bytes": self.message_utf8_bytes,
        }


def _validate_message(message: Any) -> int:
    if not isinstance(message, str) or not message or message != message.strip():
        raise CoreValidationError("SAFE_PREVIEW_MESSAGE_INVALID", "Message must be non-empty text without edge whitespace.")
    try:
        encoded = message.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise CoreValidationError("SAFE_PREVIEW_MESSAGE_INVALID", "Message contains invalid Unicode.") from exc
    if len(encoded) > 256:
        raise CoreValidationError("SAFE_PREVIEW_MESSAGE_TOO_LARGE", "Message exceeds 256 UTF-8 bytes.")
    for char in message:
        codepoint = ord(char)
        category = unicodedata.category(char)
        if category in {"Cc", "Cs"} or codepoint in _BIDI_CONTROLS:
            raise CoreValidationError("SAFE_PREVIEW_MESSAGE_INVALID", "Message contains a forbidden control character.")
    if any(pattern.search(message) for pattern in _SECRET_PATTERNS):
        raise CoreValidationError("SAFE_PREVIEW_NOT_REVIEWABLE", "Message resembles secret-bearing content.")
    return len(encoded)


def validate_echo_message(message: Any) -> int:
    """Validate fixture message text before it enters canonical action input."""
    return _validate_message(message)


def build_echo_safe_preview(
    *,
    canonical_input: CanonicalActionInput,
    snapshot: ActionSnapshot,
) -> SafePreviewProjection:
    """Build an in-memory preview bound to one exact fixture snapshot."""
    verify_canonical_action_input(canonical_input)
    verify_action_snapshot(snapshot)
    if (snapshot.operation != _FIXTURE_OPERATION
            or snapshot.skill_id != _FIXTURE_OPERATION
            or snapshot.skill_version != _FIXTURE_SKILL_VERSION
            or snapshot.target_ref != _FIXTURE_TARGET
            or snapshot.privacy != "local_only"
            or snapshot.risk_level != "L1"
            or snapshot.reversibility != "reversible"
            or snapshot.policy_decision not in {"allowed", "approval_required"}):
        raise CoreValidationError("SAFE_PREVIEW_BINDING_MISMATCH", "Snapshot is not the fixed inert echo fixture.")
    if (snapshot.parameters_digest != canonical_input.parameters_digest
            or snapshot.data_scope_digest != canonical_input.data_scope_digest):
        raise CoreValidationError("SAFE_PREVIEW_BINDING_MISMATCH", "Snapshot digests do not match canonical action input.")

    try:
        parameters = json.loads(canonical_input.parameters_json)
        scope = json.loads(canonical_input.data_scope_json)
    except (TypeError, ValueError) as exc:
        raise CoreValidationError("SAFE_PREVIEW_INPUT_INVALID", "Canonical fixture input is malformed.") from exc
    if not isinstance(parameters, dict) or set(parameters) != {"message"}:
        raise CoreValidationError("SAFE_PREVIEW_INPUT_INVALID", "Echo fixture accepts only the exact message field.")
    if (scope["permissions"] != []
            or scope["network_access"] is not False
            or scope["sends_data_to_external_services"] is not False
            or scope["external_services"] != []
            or scope["privacy"] != "local_only"):
        raise CoreValidationError("SAFE_PREVIEW_SCOPE_INVALID", "Echo fixture must have no resource or network scope.")
    message = parameters["message"]
    message_bytes = _validate_message(message)
    payload = {
        "schema_version": "0.1",
        "operation_id": _FIXTURE_OPERATION,
        "operation_label": _OPERATION_LABEL,
        "target_id": _FIXTURE_TARGET,
        "target_label": _TARGET_LABEL,
        "task_id": snapshot.task_id,
        "step_id": snapshot.step_id,
        "session_id": snapshot.session_id,
        "skill_id": snapshot.skill_id,
        "skill_version": snapshot.skill_version,
        "manifest_digest": snapshot.manifest_digest,
        "snapshot_digest": snapshot.snapshot_digest,
        "parameters_digest": canonical_input.parameters_digest,
        "data_scope_digest": canonical_input.data_scope_digest,
        "privacy": snapshot.privacy,
        "risk_level": snapshot.risk_level,
        "reversibility": snapshot.reversibility,
        "policy_decision": snapshot.policy_decision,
        "message": message,
        "message_utf8_bytes": message_bytes,
    }
    return SafePreviewProjection(**payload, preview_digest=sha256_digest(payload))


def verify_echo_safe_preview(preview: SafePreviewProjection) -> None:
    """Verify the projection's immutable payload digest and fixture labels."""
    if not isinstance(preview, SafePreviewProjection):
        raise CoreValidationError("SAFE_PREVIEW_INVALID", "Expected a Core safe preview projection.")
    if (preview.operation_id != _FIXTURE_OPERATION
            or preview.operation_label != _OPERATION_LABEL
            or preview.target_id != _FIXTURE_TARGET
            or preview.target_label != _TARGET_LABEL
            or preview.schema_version != "0.1"
            or preview.skill_id != _FIXTURE_OPERATION
            or preview.skill_version != _FIXTURE_SKILL_VERSION
            or preview.privacy != "local_only"
            or preview.risk_level != "L1"
            or preview.reversibility != "reversible"
            or preview.policy_decision not in {"allowed", "approval_required"}
            or any(not isinstance(value, str) or not value for value in (
                preview.task_id, preview.step_id, preview.session_id,
            ))
            or any(not isinstance(value, str)
                   or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None
                   for value in (
                       preview.manifest_digest, preview.snapshot_digest,
                       preview.parameters_digest, preview.data_scope_digest,
                   ))
            or type(preview.message_utf8_bytes) is not int
            or not 1 <= preview.message_utf8_bytes <= 256):
        raise CoreValidationError("SAFE_PREVIEW_INVALID", "Safe preview catalogue or binding metadata is invalid.")
    _validate_message(preview.message)
    if preview.message_utf8_bytes != len(preview.message.encode("utf-8")):
        raise CoreValidationError("SAFE_PREVIEW_INVALID", "Safe preview message byte count is inconsistent.")
    if sha256_digest(preview.payload()) != preview.preview_digest:
        raise CoreValidationError("SAFE_PREVIEW_MISMATCH", "Safe preview digest does not match its contents.")
