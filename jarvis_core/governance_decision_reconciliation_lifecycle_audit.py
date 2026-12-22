"""Read-only aggregate governance audit with compact, replayable comparison references."""
from __future__ import annotations

import base64
import json
from itertools import combinations

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_bundle import (
    verify_governance_decision_reconciliation_lifecycle_bundle,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_comparison import (
    build_governance_decision_reconciliation_lifecycle_comparison,
    verify_governance_decision_reconciliation_lifecycle_comparison,
)

AUDIT_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit"
AUDIT_SCHEMA_VERSION = "0.2"
LEGACY_AUDIT_SCHEMA_VERSION = "0.1"
MAX_AUDIT_BYTES = 96 * 1024 * 1024
MAX_INVENTORY = 32


class GovernanceDecisionReconciliationLifecycleAuditError(ValueError):
    """Decision reconciliation lifecycle audit evidence is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "duplicate JSON key"
            )
        result[key] = value
    return result


def _reject_constant(_value):
    raise GovernanceDecisionReconciliationLifecycleAuditError(
        "non-finite JSON value"
    )


def _build(
    bundle_payloads, comparison_payloads, *, schema_version, comparison_count=None
):
    max_comparisons = MAX_INVENTORY * (MAX_INVENTORY - 1) // 2
    if (not isinstance(bundle_payloads, list) or not 2 <= len(bundle_payloads) <= MAX_INVENTORY
            or isinstance(comparison_count, bool) or not isinstance(comparison_count, int)
            or not 0 <= comparison_count <= max_comparisons):
        raise GovernanceDecisionReconciliationLifecycleAuditError("inventory size/type invalid")
    if schema_version == LEGACY_AUDIT_SCHEMA_VERSION:
        if not isinstance(comparison_payloads, list) or len(comparison_payloads) != comparison_count:
            raise GovernanceDecisionReconciliationLifecycleAuditError("legacy comparison inventory invalid")
    else:
        try:
            comparison_payloads = iter(comparison_payloads)
        except TypeError as exc:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison payloads must be iterable"
            ) from exc
    encoded_payload_bytes = 0
    for payload in bundle_payloads:
        if not isinstance(payload, bytes) or not payload:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "bundle payloads must be non-empty bytes"
            )
        encoded_payload_bytes += 4 * ((len(payload) + 2) // 3)
        if encoded_payload_bytes > MAX_AUDIT_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "encoded bundle inventory exceeds audit size limit"
            )
    if schema_version == LEGACY_AUDIT_SCHEMA_VERSION:
        for payload in comparison_payloads:
            if not isinstance(payload, bytes) or not payload:
                raise GovernanceDecisionReconciliationLifecycleAuditError(
                    "legacy comparison payloads must be non-empty bytes"
                )
            encoded_payload_bytes += 4 * ((len(payload) + 2) // 3)
            if encoded_payload_bytes > MAX_AUDIT_BYTES:
                raise GovernanceDecisionReconciliationLifecycleAuditError(
                    "encoded legacy comparisons exceed audit size limit"
                )

    inventory = {}
    records = []
    for payload in bundle_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_bundle(payload)
        digest = verified["bundle_digest"]
        if digest in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "duplicate lifecycle bundle in inventory"
            )
        inventory[digest] = payload
        records.append({
            "bundle_digest": digest,
            "reconciliation_digest": verified["reconciliation_digest"],
            "lifecycle_id": verified["lifecycle_id"],
            "state": verified["state"],
            "state_version": verified["state_version"],
            "event_count": verified["event_count"],
        })
    expected_pairs = {
        tuple(sorted((left, right)))
        for left, right in combinations(inventory, 2)
    }
    seen_pairs = set()
    comparisons = []
    dispositions = []
    observed_comparisons = 0
    for payload in comparison_payloads:
        observed_comparisons += 1
        if observed_comparisons > comparison_count:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison inventory contains too many entries"
            )
        verified = verify_governance_decision_reconciliation_lifecycle_comparison(payload)
        raw = json.loads(payload.decode("utf-8"))
        left_digest, right_digest = raw["left_bundle_digest"], raw["right_bundle_digest"]
        if left_digest not in inventory or right_digest not in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison references bundle outside supplied inventory"
            )
        try:
            embedded_left = base64.b64decode(raw["left_bundle_b64"], validate=True)
            embedded_right = base64.b64decode(raw["right_bundle_b64"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison embedded bundle references are invalid"
            ) from exc
        if embedded_left != inventory[left_digest] or embedded_right != inventory[right_digest]:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison does not embed the exact inventory payload bytes"
            )
        pair = tuple(sorted((left_digest, right_digest)))
        if pair in seen_pairs:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "duplicate pairwise comparison"
            )
        seen_pairs.add(pair)
        comparisons.append({
            "comparison_digest": verified["comparison_digest"],
            "left_bundle_digest": left_digest,
            "right_bundle_digest": right_digest,
            "disposition": verified["disposition"],
            "common_prefix_events": verified["common_prefix_events"],
        })
        dispositions.append(verified["disposition"])
    if observed_comparisons != comparison_count:
        raise GovernanceDecisionReconciliationLifecycleAuditError(
            "comparison inventory count mismatch"
        )
    comparisons.sort(key=lambda item: (
        min(item["left_bundle_digest"], item["right_bundle_digest"]),
        max(item["left_bundle_digest"], item["right_bundle_digest"]),
    ))
    scopes = {item["reconciliation_digest"] for item in records}
    missing_pairs = sorted(expected_pairs - seen_pairs)
    if len(scopes) > 1:
        disposition = "INCOMPARABLE_SCOPE"
    elif missing_pairs:
        disposition = "INSUFFICIENT_COMPARISON_EVIDENCE"
    elif "DIVERGENT" in dispositions:
        disposition = "DIVERGENCE_REQUIRES_HUMAN_REVIEW"
    elif "INCOMPARABLE_SCOPE" in dispositions:
        disposition = "INCOMPARABLE_COMPARISON_EVIDENCE"
    elif "LEFT_AHEAD" in dispositions or "RIGHT_AHEAD" in dispositions:
        disposition = "PROGRESSION_REQUIRES_HUMAN_REVIEW"
    else:
        disposition = "CONSISTENT_WITH_SUPPLIED_EVIDENCE"
    body = {
        "format": AUDIT_FORMAT,
        "schema_version": schema_version,
        "bundle_payloads_b64": [
            base64.b64encode(item).decode("ascii") for item in bundle_payloads
        ],
        "bundle_inventory": records,
        "comparison_inventory": comparisons,
        "missing_pair_count": len(missing_pairs),
        "disposition": disposition,
        "human_review_required": disposition != "CONSISTENT_WITH_SUPPLIED_EVIDENCE",
        "authoritative_device_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "reviewer_identity_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "audit covers only the exact portable lifecycle bundles and pairwise comparisons supplied",
            "all pairs must be represented before a consistent result is reported",
            "a longer lifecycle is not presumed authoritative or complete",
            "reviewer labels and timestamps are not authenticated identity or trusted time",
            "unkeyed digests do not establish external custody or anti-rollback protection",
            "the audit does not merge histories, select a source, or authorize or execute recovery",
        ],
    }
    if schema_version == LEGACY_AUDIT_SCHEMA_VERSION:
        body["comparison_payloads_b64"] = [
            base64.b64encode(item).decode("ascii") for item in comparison_payloads
        ]
    return {**body, "audit_digest": _digest(body)}


def build_governance_decision_reconciliation_lifecycle_audit(
    bundle_payloads: list[bytes], comparison_payloads: list[bytes] | None = None
) -> bytes:
    """Build a compact audit; comparisons are represented by replayable bundle references."""
    try:
        if not isinstance(bundle_payloads, list) or (
            comparison_payloads is not None and not isinstance(comparison_payloads, list)
        ):
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "audit inputs must be lists"
            )
        comparison_payloads = comparison_payloads if comparison_payloads is not None else []
        report = _build(
            bundle_payloads, comparison_payloads,
            schema_version=AUDIT_SCHEMA_VERSION,
            comparison_count=len(comparison_payloads),
        )
        payload = canonical_json(report).encode("utf-8")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditError("invalid audit inputs") from exc
    if len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditError("audit exceeds size limit")
    return payload


def _decode_base64_list(value):
    if not isinstance(value, list):
        raise GovernanceDecisionReconciliationLifecycleAuditError(
            "encoded payload inventory must be a list"
        )
    decoded = []
    for item in value:
        if not isinstance(item, str):
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "encoded payload must be a string"
            )
        raw = base64.b64decode(item, validate=True)
        if base64.b64encode(raw).decode("ascii") != item:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "non-canonical base64"
            )
        decoded.append(raw)
    return decoded


def _reconstruct_comparisons(bundle_payloads, comparison_inventory):
    if not isinstance(comparison_inventory, list):
        raise GovernanceDecisionReconciliationLifecycleAuditError(
            "comparison inventory must be a list"
        )
    payload_by_digest = {}
    for bundle_payload in bundle_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_bundle(
            bundle_payload
        )
        payload_by_digest[verified["bundle_digest"]] = bundle_payload

    def iter_comparisons():
        for item in comparison_inventory:
            if not isinstance(item, dict) or set(item) != {
                "comparison_digest", "left_bundle_digest", "right_bundle_digest",
                "disposition", "common_prefix_events",
            }:
                raise GovernanceDecisionReconciliationLifecycleAuditError(
                    "comparison inventory entry schema mismatch"
                )
            left_digest = item["left_bundle_digest"]
            right_digest = item["right_bundle_digest"]
            if left_digest not in payload_by_digest or right_digest not in payload_by_digest:
                raise GovernanceDecisionReconciliationLifecycleAuditError(
                    "comparison references bundle outside supplied inventory"
                )
            yield build_governance_decision_reconciliation_lifecycle_comparison(
                payload_by_digest[left_digest], payload_by_digest[right_digest]
            )

    return iter_comparisons()

def verify_governance_decision_reconciliation_lifecycle_audit(payload: bytes) -> dict:
    """Replay bundles and reconstruct pairwise comparisons from their exact references."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditError("audit payload size/type invalid")
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        if not isinstance(value, dict):
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "audit payload must be a JSON object"
            )
        schema_version = value.get("schema_version")
        bundles = _decode_base64_list(value.get("bundle_payloads_b64"))
        if schema_version == LEGACY_AUDIT_SCHEMA_VERSION:
            required = {
                "format", "schema_version", "bundle_payloads_b64",
                "comparison_payloads_b64", "bundle_inventory", "comparison_inventory",
                "missing_pair_count", "disposition", "human_review_required",
                "authoritative_device_selected", "histories_merged", "source_history_modified",
                "reviewer_identity_authenticated", "trusted_time_established",
                "external_custody_authenticated", "recovery_authorized", "recovery_executed",
                "limitations", "audit_digest",
            }
            if set(value) != required:
                raise GovernanceDecisionReconciliationLifecycleAuditError(
                    "legacy audit schema mismatch"
                )
            comparisons = _decode_base64_list(value["comparison_payloads_b64"])
        elif schema_version == AUDIT_SCHEMA_VERSION:
            required = {
                "format", "schema_version", "bundle_payloads_b64",
                "bundle_inventory", "comparison_inventory", "missing_pair_count",
                "disposition", "human_review_required", "authoritative_device_selected",
                "histories_merged", "source_history_modified",
                "reviewer_identity_authenticated", "trusted_time_established",
                "external_custody_authenticated", "recovery_authorized", "recovery_executed",
                "limitations", "audit_digest",
            }
            if set(value) != required:
                raise GovernanceDecisionReconciliationLifecycleAuditError(
                    "audit schema mismatch"
                )
            comparison_inventory = value["comparison_inventory"]
            if (not isinstance(comparison_inventory, list)
                    or len(comparison_inventory) > MAX_INVENTORY * (MAX_INVENTORY - 1) // 2):
                raise GovernanceDecisionReconciliationLifecycleAuditError(
                    "comparison inventory size/type invalid"
                )
            comparisons = _reconstruct_comparisons(bundles, comparison_inventory)
        else:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "unsupported audit format"
            )
        if value.get("format") != AUDIT_FORMAT:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "unsupported audit format"
            )
        rebuilt = canonical_json(
            _build(
                bundles, comparisons, schema_version=schema_version,
                comparison_count=(
                    len(comparisons) if schema_version == LEGACY_AUDIT_SCHEMA_VERSION
                    else len(value["comparison_inventory"])
                ),
            )
        ).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "audit replay mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditError("invalid audit evidence") from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "bundle_count": len(value["bundle_inventory"]),
        "comparison_count": len(value["comparison_inventory"]),
        "missing_pair_count": value["missing_pair_count"],
        "human_review_required": value["human_review_required"],
        "authoritative_device_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "audit_digest": value["audit_digest"],
    }
