"""Portable end-to-end governance audit history review workflow (offline/read-only)."""
from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_policy_lifecycle_audit_reconciliation import (
    build_governance_policy_lifecycle_audit_reconciliation,
    verify_governance_policy_lifecycle_audit_reconciliation,
    GovernancePolicyLifecycleAuditReconciliationError,
)
from jarvis_core.governance_policy_lifecycle_audit_conflict_plan import (
    build_governance_policy_lifecycle_audit_conflict_plan,
    verify_governance_policy_lifecycle_audit_conflict_plan,
    GovernancePolicyLifecycleAuditConflictPlanError,
)

WORKFLOW_FORMAT = "jarvis-governance-audit-history-resolution-workflow"
WORKFLOW_SCHEMA_VERSION = "0.1"
MAX_WORKFLOW_BYTES = 96 * 1024 * 1024
REVIEW_DECISIONS = {
    "ACKNOWLEDGE", "REQUEST_MORE_EVIDENCE", "KEEP_SEPARATE",
    "ESCALATE", "CLOSE_WITHOUT_RESOLUTION",
}


class GovernanceAuditHistoryResolutionWorkflowError(ValueError):
    """Portable governance audit resolution workflow evidence is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceAuditHistoryResolutionWorkflowError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceAuditHistoryResolutionWorkflowError("non-finite JSON number")


def _validate_review(review_record):
    if review_record is None:
        return None
    required = {"decision", "reviewer_label", "reviewed_at", "note"}
    normalized = required | {
        "reviewer_identity_authenticated", "review_authorization_authenticated"
    }
    if not isinstance(review_record, dict) or frozenset(review_record) not in {frozenset(required), frozenset(normalized)}:
        raise GovernanceAuditHistoryResolutionWorkflowError("human review record schema mismatch")
    if (set(review_record) == normalized and (
            review_record["reviewer_identity_authenticated"] is not False
            or review_record["review_authorization_authenticated"] is not False)):
        raise GovernanceAuditHistoryResolutionWorkflowError("review authentication claims are not accepted")
    if not isinstance(review_record["decision"], str) or review_record["decision"] not in REVIEW_DECISIONS:
        raise GovernanceAuditHistoryResolutionWorkflowError("unsupported human review decision")
    for field in ("reviewer_label", "note"):
        if not isinstance(review_record[field], str) or not review_record[field].strip():
            raise GovernanceAuditHistoryResolutionWorkflowError(f"{field} must be non-empty")
    if len(review_record["reviewer_label"]) > 160 or len(review_record["note"]) > 4000:
        raise GovernanceAuditHistoryResolutionWorkflowError("human review text exceeds size limit")
    timestamp = review_record["reviewed_at"]
    if not isinstance(timestamp, str) or not timestamp:
        raise GovernanceAuditHistoryResolutionWorkflowError("reviewed_at must be timezone-aware ISO-8601")
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GovernanceAuditHistoryResolutionWorkflowError("invalid reviewed_at") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceAuditHistoryResolutionWorkflowError("reviewed_at must include timezone")
    return {
        "decision": review_record["decision"],
        "reviewer_label": review_record["reviewer_label"].strip(),
        "reviewed_at": timestamp,
        "note": review_record["note"].strip(),
        "reviewer_identity_authenticated": False,
        "review_authorization_authenticated": False,
    }


def _projection(left_history: bytes, right_history: bytes, review_record=None) -> dict:
    reconciliation = build_governance_policy_lifecycle_audit_reconciliation(
        left_history, right_history
    )
    plan = build_governance_policy_lifecycle_audit_conflict_plan(reconciliation)
    # Both builders validate their inputs. The conflict-plan builder also
    # replays the reconciliation, so parse their freshly built canonical
    # outputs here instead of repeating the same expensive nested verification.
    reconciliation_result = json.loads(reconciliation.decode("utf-8"))
    plan_result = json.loads(plan.decode("utf-8"))
    review = _validate_review(review_record)
    workflow_state = "PENDING_HUMAN_REVIEW" if review is None else "HUMAN_REVIEW_RECORDED"
    body = {
        "format": WORKFLOW_FORMAT,
        "schema_version": WORKFLOW_SCHEMA_VERSION,
        "left_history_b64": base64.b64encode(left_history).decode("ascii"),
        "right_history_b64": base64.b64encode(right_history).decode("ascii"),
        "reconciliation_b64": base64.b64encode(reconciliation).decode("ascii"),
        "conflict_plan_b64": base64.b64encode(plan).decode("ascii"),
        "reconciliation_digest": reconciliation_result["reconciliation_digest"],
        "plan_digest": plan_result["plan_digest"],
        "source_disposition": reconciliation_result["disposition"],
        "plan_disposition": plan_result["disposition"],
        "workflow_state": workflow_state,
        "human_review": review,
        "automatic_source_selection": False,
        "automatic_merge": False,
        "restore_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "reviewer_identity_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "limitations": [
            "workflow replays only the exact two supplied portable audit histories",
            "human review fields are caller-supplied labels and statements, not authenticated identity or authorization",
            "review timestamps are timezone-aware syntax only and are not trusted time",
            "unkeyed digests do not establish external custody, completeness, or anti-rollback protection",
            "no source is selected, histories are merged, stores are changed, or recovery is authorized or executed",
        ],
    }
    return {**body, "workflow_digest": _digest(body)}


def build_governance_audit_history_resolution_workflow(
    left_history: bytes, right_history: bytes, *, human_review: dict | None = None
) -> bytes:
    """Build a complete portable review workflow; optional review is an unauthenticated record."""
    try:
        workflow = _projection(left_history, right_history, human_review)
        payload = canonical_json(workflow).encode("utf-8")
    except (GovernancePolicyLifecycleAuditReconciliationError,
            GovernancePolicyLifecycleAuditConflictPlanError) as exc:
        raise GovernanceAuditHistoryResolutionWorkflowError(
            "input history failed verification or conflict planning"
        ) from exc
    if len(payload) > MAX_WORKFLOW_BYTES:
        raise GovernanceAuditHistoryResolutionWorkflowError("workflow exceeds size limit")
    return payload


def verify_governance_audit_history_resolution_workflow(payload: bytes) -> dict:
    """Offline replay all source evidence, reconciliation, plan, and review binding."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_WORKFLOW_BYTES:
        raise GovernanceAuditHistoryResolutionWorkflowError(
            "payload must be non-empty bytes within size limit"
        )
    try:
        workflow = json.loads(payload.decode("utf-8", errors="strict"),
                              object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
        required = {
            "format", "schema_version", "left_history_b64", "right_history_b64",
            "reconciliation_b64", "conflict_plan_b64", "reconciliation_digest",
            "plan_digest", "source_disposition", "plan_disposition", "workflow_state",
            "human_review", "automatic_source_selection", "automatic_merge",
            "restore_performed", "recovery_authorized", "recovery_executed",
            "reviewer_identity_authenticated", "trusted_time_established",
            "external_custody_authenticated", "limitations", "workflow_digest",
        }
        if not isinstance(workflow, dict) or set(workflow) != required:
            raise GovernanceAuditHistoryResolutionWorkflowError("workflow schema mismatch")
        left = base64.b64decode(workflow["left_history_b64"], validate=True)
        right = base64.b64decode(workflow["right_history_b64"], validate=True)
        expected = canonical_json(_projection(left, right, workflow["human_review"])).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, binascii.Error,
            GovernancePolicyLifecycleAuditReconciliationError,
            GovernancePolicyLifecycleAuditConflictPlanError) as exc:
        raise GovernanceAuditHistoryResolutionWorkflowError(
            "invalid embedded workflow evidence"
        ) from exc
    if expected != payload:
        raise GovernanceAuditHistoryResolutionWorkflowError(
            "workflow does not replay exactly"
        )
    return {
        "verified": True,
        "workflow_state": workflow["workflow_state"],
        "source_disposition": workflow["source_disposition"],
        "plan_disposition": workflow["plan_disposition"],
        "human_review_recorded": workflow["human_review"] is not None,
        "reviewer_identity_authenticated": False,
        "automatic_source_selection": False,
        "automatic_merge": False,
        "restore_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "workflow_digest": workflow["workflow_digest"],
    }
