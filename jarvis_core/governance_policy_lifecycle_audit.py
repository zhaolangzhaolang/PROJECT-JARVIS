"""Read-only aggregate audit of governance policy lifecycle evidence."""
from __future__ import annotations

import base64
import binascii
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_policy_lifecycle_bundle import (
    verify_governance_policy_lifecycle_bundle,
    GovernancePolicyLifecycleBundleError,
)
from jarvis_core.governance_policy_lifecycle_comparison import (
    verify_governance_policy_lifecycle_comparison,
    GovernancePolicyLifecycleComparisonError,
)

AUDIT_FORMAT = "jarvis-governance-policy-lifecycle-governance-audit"
AUDIT_SCHEMA_VERSION = "0.1"
MAX_AUDIT_BYTES = 48 * 1024 * 1024
MAX_INPUTS = 32


class GovernancePolicyLifecycleAuditError(ValueError):
    """Governance policy lifecycle audit evidence is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernancePolicyLifecycleAuditError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernancePolicyLifecycleAuditError("non-finite JSON number")


def _build_projection(bundle_payloads: list[bytes], comparison_payloads: list[bytes]) -> dict:
    if (not isinstance(bundle_payloads, list) or not bundle_payloads
            or len(bundle_payloads) > MAX_INPUTS
            or not isinstance(comparison_payloads, list)
            or len(comparison_payloads) > MAX_INPUTS):
        raise GovernancePolicyLifecycleAuditError("invalid audit input counts")
    verified_bundles = []
    bundle_digests = set()
    for payload in bundle_payloads:
        result = verify_governance_policy_lifecycle_bundle(payload)
        encoded = base64.b64encode(payload).decode("ascii")
        digest = _digest({"payload_b64": encoded})
        if digest in bundle_digests:
            raise GovernancePolicyLifecycleAuditError("duplicate lifecycle bundle")
        bundle_digests.add(digest)
        verified_bundles.append((digest, result, json.loads(payload.decode("utf-8"))))
    comparisons = []
    dispositions = []
    for payload in comparison_payloads:
        result = verify_governance_policy_lifecycle_comparison(payload)
        report = json.loads(payload.decode("utf-8"))
        left = base64.b64decode(report["left_bundle_b64"], validate=True)
        right = base64.b64decode(report["right_bundle_b64"], validate=True)
        left_digest = _digest({"payload_b64": base64.b64encode(left).decode("ascii")})
        right_digest = _digest({"payload_b64": base64.b64encode(right).decode("ascii")})
        if left_digest not in bundle_digests or right_digest not in bundle_digests:
            raise GovernancePolicyLifecycleAuditError(
                "comparison references a bundle absent from the supplied inventory"
            )
        comparisons.append({
            "comparison_digest": result["comparison_digest"],
            "disposition": result["disposition"],
            "common_prefix_events": result["common_prefix_events"],
            "left_bundle_digest": left_digest,
            "right_bundle_digest": right_digest,
        })
        dispositions.append(result["disposition"])
    decision_digests = sorted({item[1]["decision_digest"] for item in verified_bundles})
    if len(decision_digests) != 1:
        disposition = "INCOMPARABLE_SCOPE"
    elif any(item in {"DIVERGENT"} for item in dispositions):
        disposition = "DIVERGENCE_REQUIRES_QUARANTINE"
    elif any(item == "INCOMPARABLE" for item in dispositions):
        disposition = "INCOMPARABLE_EVIDENCE"
    elif any(item in {"LEFT_AHEAD", "RIGHT_AHEAD"} for item in dispositions):
        disposition = "PROGRESSION_REQUIRES_REVIEW"
    elif comparison_payloads:
        disposition = "CONSISTENT_WITH_SUPPLIED_EVIDENCE"
    else:
        disposition = "INSUFFICIENT_COMPARISON_EVIDENCE"
    states = sorted({item[1]["state"] for item in verified_bundles})
    versions = sorted({item[1]["state_version"] for item in verified_bundles})
    lifecycle_ids = sorted({item[1]["lifecycle_id"] for item in verified_bundles})
    body = {
        "format": AUDIT_FORMAT,
        "schema_version": AUDIT_SCHEMA_VERSION,
        "bundle_payloads_b64": [
            base64.b64encode(payload).decode("ascii") for payload in bundle_payloads
        ],
        "comparison_payloads_b64": [
            base64.b64encode(payload).decode("ascii") for payload in comparison_payloads
        ],
        "bundle_digests": sorted(bundle_digests),
        "comparison_summaries": sorted(comparisons, key=lambda item: item["comparison_digest"]),
        "decision_digests": decision_digests,
        "lifecycle_states": states,
        "lifecycle_versions": versions,
        "device_local_lifecycle_ids": lifecycle_ids,
        "disposition": disposition,
        "human_review_recorded": any(state in {"reviewed", "dismissed", "quarantined"} for state in states),
        "all_supplied_histories_same_head": bool(comparison_payloads)
            and all(item in {"IDENTICAL"} for item in dispositions),
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "authoritative_device_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "audit covers only the exact supplied portable lifecycle bundles and comparisons",
            "a locally recorded review state is not proof of reviewer identity or authorization",
            "event digests and report digests are unkeyed and do not authenticate custody or trusted time",
            "a longer or reviewed history is not automatically authoritative or complete",
            "no merge, source selection, restore, provider call, authorization, or execution occurs",
        ],
    }
    return {**body, "audit_digest": _digest(body)}


def build_governance_policy_lifecycle_audit(
    bundle_payloads: list[bytes], comparison_payloads: list[bytes] | None = None
) -> bytes:
    """Create a deterministic read-only audit over a supplied evidence inventory."""
    try:
        report = _build_projection(bundle_payloads, comparison_payloads or [])
        payload = canonical_json(report).encode("utf-8")
    except (GovernancePolicyLifecycleBundleError,
            GovernancePolicyLifecycleComparisonError) as exc:
        raise GovernancePolicyLifecycleAuditError("input evidence failed verification") from exc
    if len(payload) > MAX_AUDIT_BYTES:
        raise GovernancePolicyLifecycleAuditError("audit exceeds size limit")
    return payload


def verify_governance_policy_lifecycle_audit(payload: bytes) -> dict:
    """Offline replay of every embedded bundle/comparison and exact audit report."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_AUDIT_BYTES:
        raise GovernancePolicyLifecycleAuditError("payload must be non-empty bytes within size limit")
    try:
        report = json.loads(payload.decode("utf-8", errors="strict"),
                            object_pairs_hook=_pairs_no_duplicates, parse_constant=_reject_constant)
        required = {
            "format", "schema_version", "bundle_payloads_b64", "comparison_payloads_b64",
            "bundle_digests", "comparison_summaries", "decision_digests", "lifecycle_states",
            "lifecycle_versions", "device_local_lifecycle_ids", "disposition",
            "human_review_recorded", "all_supplied_histories_same_head",
            "external_custody_authenticated", "trusted_time_established",
            "history_completeness_established", "authoritative_device_selected",
            "recovery_authorized", "recovery_executed", "limitations", "audit_digest",
        }
        if not isinstance(report, dict) or set(report) != required:
            raise GovernancePolicyLifecycleAuditError("audit schema mismatch")
        bundles = [base64.b64decode(item, validate=True) for item in report["bundle_payloads_b64"]]
        comparisons = [base64.b64decode(item, validate=True) for item in report["comparison_payloads_b64"]]
        expected = canonical_json(_build_projection(bundles, comparisons)).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, binascii.Error,
            GovernancePolicyLifecycleBundleError, GovernancePolicyLifecycleComparisonError) as exc:
        raise GovernancePolicyLifecycleAuditError("invalid embedded audit evidence") from exc
    if expected != payload:
        raise GovernancePolicyLifecycleAuditError("audit report does not replay exactly")
    return {
        "verified": True,
        "disposition": report["disposition"],
        "bundle_count": len(report["bundle_payloads_b64"]),
        "comparison_count": len(report["comparison_payloads_b64"]),
        "decision_digests": report["decision_digests"],
        "lifecycle_states": report["lifecycle_states"],
        "lifecycle_versions": report["lifecycle_versions"],
        "human_review_recorded": report["human_review_recorded"],
        "all_supplied_histories_same_head": report["all_supplied_histories_same_head"],
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "authoritative_device_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "audit_digest": report["audit_digest"],
    }
