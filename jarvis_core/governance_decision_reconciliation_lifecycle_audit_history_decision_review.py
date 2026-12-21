"""Read-only unified review projection over portable cross-device decision evidence."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision,
)

REVIEW_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-decision-review"
REVIEW_SCHEMA_VERSION = "0.1"
MAX_REVIEW_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(ValueError):
    """Unified offline governance evidence review is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"non-finite JSON constant is not permitted: {value}")


def _summarize_history(payload):
    verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
        payload
    )
    history = json.loads(payload.decode("utf-8"))
    decisions = []
    audit_dispositions = []
    human_review_required = False
    for entry in history["entries"]:
        decision_payload = base64.b64decode(entry["decision_payload_b64"], validate=True)
        decision = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            decision_payload
        )
        record = json.loads(decision_payload.decode("utf-8"))
        decisions.append(decision["decision"])
        audit_dispositions.append(decision["audit_disposition"])
        human_review_required = human_review_required or decision["audit_disposition"] != "CONSISTENT_WITH_SUPPLIED_EVIDENCE"
    return {
        "stream_id": verified["stream_id"],
        "history_digest": verified["history_digest"],
        "generation_count": verified["entry_count"],
        "decisions": decisions,
        "audit_dispositions": audit_dispositions,
        "latest_decision": decisions[-1],
        "latest_audit_disposition": audit_dispositions[-1],
        "human_review_required": human_review_required,
    }


def _build(comparison_payload):
    comparison = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
        comparison_payload
    )
    raw_comparison = json.loads(comparison_payload.decode("utf-8"))
    left_history = base64.b64decode(raw_comparison["left_history_b64"], validate=True)
    right_history = base64.b64decode(raw_comparison["right_history_b64"], validate=True)
    left = _summarize_history(left_history)
    right = _summarize_history(right_history)
    body = {
        "format": REVIEW_FORMAT,
        "schema_version": REVIEW_SCHEMA_VERSION,
        "comparison_payload_b64": base64.b64encode(comparison_payload).decode("ascii"),
        "comparison_digest": comparison["comparison_digest"],
        "comparison_disposition": comparison["disposition"],
        "common_semantic_prefix": comparison["common_semantic_prefix"],
        "left_review": left,
        "right_review": right,
        "human_review_required": (
            comparison["disposition"] != "IDENTICAL"
            or left["human_review_required"]
            or right["human_review_required"]
        ),
        "authoritative_history_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "review covers only the exact comparison and histories supplied",
            "nested records are replayed but reviewer identity and decision authority are not authenticated",
            "timestamps are caller supplied and do not establish trusted time",
            "unkeyed digests do not establish external custody, history completeness, or anti-rollback",
            "human_review_required is an evidence-review signal, not an authorization or execution grant",
            "the report does not select an authoritative history, merge or modify sources, or authorize or execute recovery",
        ],
    }
    return {**body, "review_digest": _digest(body)}


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
    comparison_payload: bytes,
) -> bytes:
    """Build a unified, replayable review projection without granting execution authority."""
    if not isinstance(comparison_payload, bytes) or not comparison_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
            "comparison payload must be non-empty bytes"
        )
    if len(comparison_payload) > MAX_REVIEW_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
            "comparison payload exceeds review size limit"
        )
    encoded_size = 4 * ((len(comparison_payload) + 2) // 3)
    if encoded_size + 4096 > MAX_REVIEW_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
            "embedded comparison and review metadata exceed size limit"
        )
    try:
        payload = canonical_json(_build(comparison_payload)).encode("utf-8")
    except (ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
            "comparison or nested governance evidence failed verification"
        ) from exc
    if len(payload) > MAX_REVIEW_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
            "review report exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
    payload: bytes,
) -> dict:
    """Replay the embedded comparison and all nested evidence, then verify exact projection."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_REVIEW_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
            "review payload size/type invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "comparison_payload_b64", "comparison_digest",
            "comparison_disposition", "common_semantic_prefix", "left_review", "right_review",
            "human_review_required", "authoritative_history_selected", "histories_merged",
            "source_history_modified", "reviewer_identity_authenticated",
            "decision_authority_authenticated", "external_custody_authenticated",
            "trusted_time_established", "history_completeness_established",
            "recovery_authorized", "recovery_executed", "limitations", "review_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
                "review schema mismatch"
            )
        if value["format"] != REVIEW_FORMAT or value["schema_version"] != REVIEW_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
                "unsupported review format"
            )
        if not isinstance(value["comparison_payload_b64"], str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
                "embedded comparison must be Base64 text"
            )
        comparison_payload = base64.b64decode(value["comparison_payload_b64"], validate=True)
        rebuilt = canonical_json(_build(comparison_payload)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
                "review replay, projection, or digest mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError(
            "invalid governance decision review evidence"
        ) from exc
    return {
        "verified": True,
        "comparison_disposition": value["comparison_disposition"],
        "human_review_required": value["human_review_required"],
        "left_review": value["left_review"],
        "right_review": value["right_review"],
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "review_digest": value["review_digest"],
    }
