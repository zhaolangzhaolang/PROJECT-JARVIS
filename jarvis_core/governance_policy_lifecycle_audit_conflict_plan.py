"""Deterministic, read-only conflict review planning for governance audit histories."""
from __future__ import annotations

import base64
import binascii
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_policy_lifecycle_audit_reconciliation import (
    verify_governance_policy_lifecycle_audit_reconciliation,
    GovernancePolicyLifecycleAuditReconciliationError,
    _audit_semantics,
)

CONFLICT_PLAN_FORMAT = "jarvis-governance-policy-lifecycle-audit-conflict-plan"
CONFLICT_PLAN_SCHEMA_VERSION = "0.1"
MAX_CONFLICT_PLAN_BYTES = 96 * 1024 * 1024


class GovernancePolicyLifecycleAuditConflictPlanError(ValueError):
    """Governance audit conflict plan evidence is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernancePolicyLifecycleAuditConflictPlanError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernancePolicyLifecycleAuditConflictPlanError("non-finite JSON number")


def _projection(reconciliation_payload: bytes) -> dict:
    verified = verify_governance_policy_lifecycle_audit_reconciliation(
        reconciliation_payload
    )
    report = json.loads(reconciliation_payload.decode("utf-8"))
    left = json.loads(base64.b64decode(report["left_history_b64"], validate=True))
    right = json.loads(base64.b64decode(report["right_history_b64"], validate=True))
    left_entries, right_entries = left["entries"], right["entries"]
    items = []
    if verified["disposition"] == "INCOMPARABLE_SCOPE":
        items.append({
            "kind": "SCOPE_MISMATCH",
            "generation": None,
            "left_fields": [],
            "right_fields": [],
            "review_action": "HUMAN_SCOPE_REVIEW",
            "detail": "The histories do not share a comparable decision scope.",
        })
        for side, entries in (("LEFT", left_entries), ("RIGHT", right_entries)):
            for entry in entries:
                items.append({
                    "kind": f"{side}_SUPPLIED_ONLY",
                    "generation": entry["generation"],
                    "left_fields": [],
                    "right_fields": [],
                    "review_action": "INSPECT_SOURCE_EVIDENCE",
                    "detail": f"{side.lower()} history generation is outside the other side's scope.",
                })
    else:
        for index in range(max(len(left_entries), len(right_entries))):
            le = left_entries[index] if index < len(left_entries) else None
            re = right_entries[index] if index < len(right_entries) else None
            if le is None or re is None:
                side = "RIGHT" if le is None else "LEFT"
                entry = re if le is None else le
                items.append({
                    "kind": f"{side}_ONLY_GENERATION",
                    "generation": index + 1,
                    "left_fields": [],
                    "right_fields": [],
                    "review_action": "REVIEW_UNPAIRED_HISTORY",
                    "detail": f"Generation {index + 1} is present only in the {side.lower()} history.",
                })
                continue
            lraw = base64.b64decode(le["audit_payload_b64"], validate=True)
            rraw = base64.b64decode(re["audit_payload_b64"], validate=True)
            lsem, rsem = _audit_semantics(lraw), _audit_semantics(rraw)
            if lsem == rsem:
                continue
            left_fields = sorted(key for key in set(lsem) | set(rsem) if lsem.get(key) != rsem.get(key))
            right_fields = list(left_fields)
            items.append({
                "kind": "GENERATION_DIVERGENCE",
                "generation": index + 1,
                "left_fields": left_fields,
                "right_fields": right_fields,
                "review_action": "HUMAN_REVIEW_REQUIRED",
                "detail": f"Generation {index + 1} contains different audit semantics.",
            })
    if not items:
        disposition = "NO_CONFLICT_DETECTED"
        recommendation = "RETAIN_BOTH_VERIFIED_HISTORIES"
    elif any(item["kind"] == "SCOPE_MISMATCH" for item in items):
        disposition = "SCOPE_REVIEW_REQUIRED"
        recommendation = "DO_NOT_COMPARE_UNTIL_SCOPE_IS_RECONCILED"
    elif any(item["kind"] == "GENERATION_DIVERGENCE" for item in items):
        disposition = "DIVERGENCE_REVIEW_REQUIRED"
        recommendation = "PRESERVE_BOTH_AND_REQUEST_HUMAN_REVIEW"
    else:
        disposition = "HISTORY_LENGTH_REVIEW_REQUIRED"
        recommendation = "INSPECT_UNPAIRED_GENERATIONS_WITHOUT_AUTOMATIC_SELECTION"
    body = {
        "format": CONFLICT_PLAN_FORMAT,
        "schema_version": CONFLICT_PLAN_SCHEMA_VERSION,
        "reconciliation_payload_b64": base64.b64encode(reconciliation_payload).decode("ascii"),
        "reconciliation_digest": verified["reconciliation_digest"],
        "source_disposition": verified["disposition"],
        "left_generation": verified["left_generation"],
        "right_generation": verified["right_generation"],
        "common_prefix_generations": verified["common_prefix_generations"],
        "disposition": disposition,
        "recommendation": recommendation,
        "review_items": items,
        "automatic_source_selection": False,
        "automatic_merge": False,
        "restore_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "limitations": [
            "plan is a deterministic review aid over the exact supplied reconciliation evidence",
            "review actions are recommendations and do not authenticate a human reviewer",
            "unpaired generations do not establish which device is authoritative",
            "no history is merged, modified, restored, selected, or executed",
        ],
    }
    return {**body, "plan_digest": _digest(body)}


def build_governance_policy_lifecycle_audit_conflict_plan(
    reconciliation_payload: bytes,
) -> bytes:
    """Create a portable conflict-review plan without resolving or executing it."""
    try:
        plan = _projection(reconciliation_payload)
        payload = canonical_json(plan).encode("utf-8")
    except GovernancePolicyLifecycleAuditReconciliationError as exc:
        raise GovernancePolicyLifecycleAuditConflictPlanError(
            "source reconciliation evidence failed verification"
        ) from exc
    if len(payload) > MAX_CONFLICT_PLAN_BYTES:
        raise GovernancePolicyLifecycleAuditConflictPlanError("conflict plan exceeds size limit")
    return payload


def verify_governance_policy_lifecycle_audit_conflict_plan(payload: bytes) -> dict:
    """Replay embedded reconciliation and exact-compare the conflict plan."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_CONFLICT_PLAN_BYTES:
        raise GovernancePolicyLifecycleAuditConflictPlanError(
            "payload must be non-empty bytes within size limit"
        )
    try:
        plan = json.loads(payload.decode("utf-8", errors="strict"),
                          object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
        required = {
            "format", "schema_version", "reconciliation_payload_b64",
            "reconciliation_digest", "source_disposition", "left_generation",
            "right_generation", "common_prefix_generations", "disposition",
            "recommendation", "review_items", "automatic_source_selection",
            "automatic_merge", "restore_performed", "recovery_authorized",
            "recovery_executed", "external_custody_authenticated",
            "trusted_time_established", "limitations", "plan_digest",
        }
        if not isinstance(plan, dict) or set(plan) != required:
            raise GovernancePolicyLifecycleAuditConflictPlanError("plan schema mismatch")
        source = base64.b64decode(plan["reconciliation_payload_b64"], validate=True)
        expected = canonical_json(_projection(source)).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, binascii.Error,
            GovernancePolicyLifecycleAuditReconciliationError) as exc:
        raise GovernancePolicyLifecycleAuditConflictPlanError(
            "invalid embedded conflict plan evidence"
        ) from exc
    if expected != payload:
        raise GovernancePolicyLifecycleAuditConflictPlanError(
            "conflict plan does not replay exactly"
        )
    return {
        "verified": True,
        "disposition": plan["disposition"],
        "recommendation": plan["recommendation"],
        "review_item_count": len(plan["review_items"]),
        "automatic_source_selection": False,
        "automatic_merge": False,
        "restore_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "plan_digest": plan["plan_digest"],
    }
