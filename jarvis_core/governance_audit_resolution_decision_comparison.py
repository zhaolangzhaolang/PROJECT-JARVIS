"""Read-only cross-device comparison for portable governance decision histories."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_audit_resolution_decision_history import (
    verify_governance_audit_resolution_decision_history,
)

COMPARISON_FORMAT = "jarvis-governance-audit-resolution-decision-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 128 * 1024 * 1024


class GovernanceAuditResolutionDecisionComparisonError(ValueError):
    """Portable decision-history comparison is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _semantic_entries(history):
    entries = []
    for item in history["entries"]:
        raw = base64.b64decode(item["decision_payload_b64"], validate=True)
        record = json.loads(raw.decode("utf-8"))
        entries.append({
            "decision": record["decision"],
            "audit_disposition": record["audit_disposition"],
            "bundle_count": record["bundle_count"],
            "comparison_count": record["comparison_count"],
            "rationale": record["rationale"],
        })
    return entries


def _compare(left, right):
    if len(left) == len(right) and left == right:
        return "IDENTICAL", len(left)
    common = 0
    for a, b in zip(left, right):
        if a != b:
            break
        common += 1
    if common == min(len(left), len(right)) and len(left) < len(right):
        return "RIGHT_AHEAD", common
    if common == min(len(left), len(right)) and len(right) < len(left):
        return "LEFT_AHEAD", common
    return "DIVERGENT", common


def build_governance_audit_resolution_decision_comparison(
    left_history_payload: bytes, right_history_payload: bytes
) -> bytes:
    """Compare verified semantic decision histories without choosing a winner."""
    try:
        left = json.loads(left_history_payload.decode("utf-8"))
        right = json.loads(right_history_payload.decode("utf-8"))
        left_verified = verify_governance_audit_resolution_decision_history(left_history_payload)
        right_verified = verify_governance_audit_resolution_decision_history(right_history_payload)
        if left["stream_id"] == right["stream_id"]:
            raise GovernanceAuditResolutionDecisionComparisonError(
                "cross-device histories must have distinct stream identifiers"
            )
        left_semantics = _semantic_entries(left)
        right_semantics = _semantic_entries(right)
        disposition, common = _compare(left_semantics, right_semantics)
        body = {
            "format": COMPARISON_FORMAT,
            "schema_version": COMPARISON_SCHEMA_VERSION,
            "left_history_b64": base64.b64encode(left_history_payload).decode("ascii"),
            "right_history_b64": base64.b64encode(right_history_payload).decode("ascii"),
            "left_history_digest": left_verified["history_digest"],
            "right_history_digest": right_verified["history_digest"],
            "left_stream_id": left_verified["stream_id"],
            "right_stream_id": right_verified["stream_id"],
            "left_generation_count": left_verified["generation_count"],
            "right_generation_count": right_verified["generation_count"],
            "common_semantic_prefix": common,
            "disposition": disposition,
            "authoritative_history_selected": False,
            "histories_merged": False,
            "recovery_authorized": False,
            "recovery_executed": False,
            "limitations": [
                "comparison covers only the exact supplied histories",
                "semantic equality does not authenticate reviewer identity or authority",
                "a longer history is not necessarily authoritative or complete",
                "stream identifiers and timestamps are caller supplied",
                "unkeyed digests do not establish external custody or trusted time",
            ],
        }
        result = {**body, "comparison_digest": _digest(body)}
        payload = canonical_json(result).encode("utf-8")
        if len(payload) > MAX_COMPARISON_BYTES:
            raise GovernanceAuditResolutionDecisionComparisonError("comparison exceeds size limit")
        return payload
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceAuditResolutionDecisionComparisonError):
            raise
        raise GovernanceAuditResolutionDecisionComparisonError("invalid decision history input") from exc


def verify_governance_audit_resolution_decision_comparison(payload: bytes) -> dict:
    """Replay both histories and the semantic comparison from exact embedded bytes."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceAuditResolutionDecisionComparisonError("comparison payload size/type invalid")
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "left_history_b64", "right_history_b64",
            "left_history_digest", "right_history_digest", "left_stream_id",
            "right_stream_id", "left_generation_count", "right_generation_count",
            "common_semantic_prefix", "disposition", "authoritative_history_selected",
            "histories_merged", "recovery_authorized", "recovery_executed",
            "limitations", "comparison_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceAuditResolutionDecisionComparisonError("comparison schema mismatch")
        if value["format"] != COMPARISON_FORMAT or value["schema_version"] != COMPARISON_SCHEMA_VERSION:
            raise GovernanceAuditResolutionDecisionComparisonError("unsupported comparison format")
        left = base64.b64decode(value["left_history_b64"], validate=True)
        right = base64.b64decode(value["right_history_b64"], validate=True)
        expected = json.loads(build_governance_audit_resolution_decision_comparison(left, right).decode("utf-8"))
        if value != expected or canonical_json(value).encode("utf-8") != payload:
            raise GovernanceAuditResolutionDecisionComparisonError("comparison replay or digest mismatch")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceAuditResolutionDecisionComparisonError):
            raise
        raise GovernanceAuditResolutionDecisionComparisonError("invalid comparison evidence") from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "common_semantic_prefix": value["common_semantic_prefix"],
        "left_generation_count": value["left_generation_count"],
        "right_generation_count": value["right_generation_count"],
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "comparison_digest": value["comparison_digest"],
    }
