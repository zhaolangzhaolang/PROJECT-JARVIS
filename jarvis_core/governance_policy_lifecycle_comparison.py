"""Read-only comparison of portable governance policy lifecycle evidence."""
from __future__ import annotations

import base64
import binascii
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_policy_lifecycle_bundle import (
    verify_governance_policy_lifecycle_bundle,
    GovernancePolicyLifecycleBundleError,
)

COMPARISON_FORMAT = "jarvis-governance-policy-lifecycle-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 24 * 1024 * 1024


class GovernancePolicyLifecycleComparisonError(ValueError):
    """Portable lifecycle comparison evidence is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernancePolicyLifecycleComparisonError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernancePolicyLifecycleComparisonError("non-finite JSON number")


def _semantic_event_digest(event: dict) -> str:
    # lifecycle_id is a local database identifier; omit it when comparing
    # semantically equivalent event histories exported by separate devices.
    semantic = {
        key: value for key, value in event.items()
        if key not in {"lifecycle_id", "previous_event_digest"}
    }
    return _digest(semantic)


def _build_projection(left_payload: bytes, right_payload: bytes) -> dict:
    left = verify_governance_policy_lifecycle_bundle(left_payload)
    right = verify_governance_policy_lifecycle_bundle(right_payload)
    left_bundle = json.loads(left_payload.decode("utf-8"))
    right_bundle = json.loads(right_payload.decode("utf-8"))
    ls, rs = left_bundle["snapshot"], right_bundle["snapshot"]
    if left["decision_digest"] != right["decision_digest"]:
        disposition = "INCOMPARABLE"
        common_prefix = 0
    else:
        le, re = left_bundle["events"], right_bundle["events"]
        common_prefix = 0
        for a, b in zip(le, re):
            if _semantic_event_digest(a["event"]) != _semantic_event_digest(b["event"]):
                break
            common_prefix += 1
        if common_prefix == len(le) == len(re):
            disposition = "IDENTICAL"
        elif common_prefix == min(len(le), len(re)):
            disposition = "LEFT_AHEAD" if len(le) > len(re) else "RIGHT_AHEAD"
        else:
            disposition = "DIVERGENT"
    body = {
        "format": COMPARISON_FORMAT,
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "left_bundle_b64": base64.b64encode(left_payload).decode("ascii"),
        "right_bundle_b64": base64.b64encode(right_payload).decode("ascii"),
        "left_bundle_digest": _digest({"payload_b64": base64.b64encode(left_payload).decode("ascii")}),
        "right_bundle_digest": _digest({"payload_b64": base64.b64encode(right_payload).decode("ascii")}),
        "disposition": disposition,
        "common_prefix_events": common_prefix,
        "left_state": ls["state"],
        "right_state": rs["state"],
        "left_state_version": ls["state_version"],
        "right_state_version": rs["state_version"],
        "same_decision_scope": disposition != "INCOMPARABLE",
        "left_lifecycle_id": left["lifecycle_id"],
        "right_lifecycle_id": right["lifecycle_id"],
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "authoritative_copy_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison covers only the exact locally supplied portable bundles",
            "matching hashes do not authenticate external custody or trusted time",
            "a longer history is not automatically authoritative or complete",
            "comparison does not select, merge, restore, authorize, or execute",
        ],
    }
    return {**body, "comparison_digest": _digest(body)}


def build_governance_policy_lifecycle_comparison(left_payload: bytes, right_payload: bytes) -> bytes:
    """Build a deterministic comparison report from two independently valid bundles."""
    try:
        report = _build_projection(left_payload, right_payload)
        payload = canonical_json(report).encode("utf-8")
    except GovernancePolicyLifecycleBundleError as exc:
        raise GovernancePolicyLifecycleComparisonError("input lifecycle bundle failed verification") from exc
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernancePolicyLifecycleComparisonError("comparison exceeds size limit")
    return payload


def verify_governance_policy_lifecycle_comparison(payload: bytes) -> dict:
    """Offline replay and exact comparison-report verification."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernancePolicyLifecycleComparisonError("payload must be non-empty bytes within size limit")
    try:
        report = json.loads(payload.decode("utf-8", errors="strict"),
                            object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
        left = base64.b64decode(report["left_bundle_b64"], validate=True)
        right = base64.b64decode(report["right_bundle_b64"], validate=True)
        expected = canonical_json(_build_projection(left, right)).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, binascii.Error,
            GovernancePolicyLifecycleBundleError) as exc:
        raise GovernancePolicyLifecycleComparisonError("invalid comparison evidence") from exc
    if expected != payload:
        raise GovernancePolicyLifecycleComparisonError("comparison report does not replay exactly")
    return {
        "verified": True,
        "disposition": report["disposition"],
        "common_prefix_events": report["common_prefix_events"],
        "left_state": report["left_state"],
        "right_state": report["right_state"],
        "left_state_version": report["left_state_version"],
        "right_state_version": report["right_state_version"],
        "same_decision_scope": report["same_decision_scope"],
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "authoritative_copy_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "comparison_digest": report["comparison_digest"],
    }
