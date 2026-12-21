"""Read-only cross-device reconciliation of persisted governance audit histories."""
from __future__ import annotations

import base64
import binascii
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_policy_lifecycle_audit_history import (
    verify_governance_policy_lifecycle_audit_history,
    GovernancePolicyLifecycleAuditHistoryError,
)

RECONCILIATION_FORMAT = "jarvis-governance-policy-lifecycle-audit-history-reconciliation"
RECONCILIATION_SCHEMA_VERSION = "0.1"
MAX_RECONCILIATION_BYTES = 96 * 1024 * 1024


class GovernancePolicyLifecycleAuditReconciliationError(ValueError):
    """Cross-device governance audit history evidence is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernancePolicyLifecycleAuditReconciliationError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernancePolicyLifecycleAuditReconciliationError("non-finite JSON number")


def _audit_semantics(audit_payload: bytes) -> dict:
    report = json.loads(audit_payload.decode("utf-8"))
    # Device-local lifecycle IDs and exact bundle-byte digests are intentionally
    # excluded. Each original bundle is still independently replay-verified.
    summaries = [
        {
            "disposition": item["disposition"],
            "common_prefix_events": item["common_prefix_events"],
        }
        for item in report["comparison_summaries"]
    ]
    return {
        "decision_digests": report["decision_digests"],
        "lifecycle_states": report["lifecycle_states"],
        "lifecycle_versions": report["lifecycle_versions"],
        "disposition": report["disposition"],
        "human_review_recorded": report["human_review_recorded"],
        "all_supplied_histories_same_head": report["all_supplied_histories_same_head"],
        "comparison_semantics": sorted(summaries, key=canonical_json),
        "bundle_count": len(report["bundle_payloads_b64"]),
        "comparison_count": len(report["comparison_payloads_b64"]),
    }


def _build_projection(left_payload: bytes, right_payload: bytes) -> dict:
    left = verify_governance_policy_lifecycle_audit_history(left_payload)
    right = verify_governance_policy_lifecycle_audit_history(right_payload)
    left_doc = json.loads(left_payload.decode("utf-8"))
    right_doc = json.loads(right_payload.decode("utf-8"))
    left_entries = left_doc["entries"]
    right_entries = right_doc["entries"]
    same_scope = (
        left_entries[0]["audit_digest"] is not None
        and bool(set(left["entries"][0:1][0]["disposition"]) if False else True)
    )
    # Histories are comparable only when their generations share at least one
    # common decision scope. Scope is derived from replayed embedded reports.
    left_semantics = []
    right_semantics = []
    left_scope = None
    right_scope = None
    for entry in left_entries:
        raw = base64.b64decode(entry["audit_payload_b64"], validate=True)
        semantic = _audit_semantics(raw)
        scope = tuple(semantic["decision_digests"])
        left_scope = scope if left_scope is None else left_scope
        left_semantics.append((scope, semantic))
    for entry in right_entries:
        raw = base64.b64decode(entry["audit_payload_b64"], validate=True)
        semantic = _audit_semantics(raw)
        scope = tuple(semantic["decision_digests"])
        right_scope = scope if right_scope is None else right_scope
        right_semantics.append((scope, semantic))
    if left_scope != right_scope:
        disposition = "INCOMPARABLE_SCOPE"
        common_prefix = 0
    else:
        common_prefix = 0
        for (lscope, lsem), (rscope, rsem) in zip(left_semantics, right_semantics):
            if lscope != rscope or lsem != rsem:
                break
            common_prefix += 1
        if common_prefix == len(left_semantics) == len(right_semantics):
            disposition = "IDENTICAL"
        elif common_prefix == min(len(left_semantics), len(right_semantics)):
            disposition = "LEFT_AHEAD" if len(left_semantics) > len(right_semantics) else "RIGHT_AHEAD"
        else:
            disposition = "DIVERGENT"
    body = {
        "format": RECONCILIATION_FORMAT,
        "schema_version": RECONCILIATION_SCHEMA_VERSION,
        "left_history_b64": base64.b64encode(left_payload).decode("ascii"),
        "right_history_b64": base64.b64encode(right_payload).decode("ascii"),
        "left_history_digest": left["history_digest"],
        "right_history_digest": right["history_digest"],
        "left_stream_id": left["stream_id"],
        "right_stream_id": right["stream_id"],
        "left_generation": left["entry_count"],
        "right_generation": right["entry_count"],
        "same_decision_scope": left_scope == right_scope,
        "disposition": disposition,
        "common_prefix_generations": common_prefix,
        "left_history_head": left["history_head"],
        "right_history_head": right["history_head"],
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "authoritative_device_selected": False,
        "automatic_merge_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison covers only exact supplied portable histories and replayed audit reports",
            "device-local stream identifiers and bundle-byte digests are not semantic identity",
            "matching generations do not prove external custody, trusted time, or completeness",
            "a longer history is not automatically authoritative and a shorter history is not proof of rollback",
            "no automatic merge, source selection, restore, provider call, authorization, or execution occurs",
        ],
    }
    return {**body, "reconciliation_digest": _digest(body)}


def build_governance_policy_lifecycle_audit_reconciliation(
    left_payload: bytes, right_payload: bytes
) -> bytes:
    """Build deterministic cross-device history reconciliation evidence."""
    try:
        report = _build_projection(left_payload, right_payload)
        payload = canonical_json(report).encode("utf-8")
    except GovernancePolicyLifecycleAuditHistoryError as exc:
        raise GovernancePolicyLifecycleAuditReconciliationError(
            "input audit history failed verification"
        ) from exc
    if len(payload) > MAX_RECONCILIATION_BYTES:
        raise GovernancePolicyLifecycleAuditReconciliationError("reconciliation exceeds size limit")
    return payload


def verify_governance_policy_lifecycle_audit_reconciliation(payload: bytes) -> dict:
    """Replay both embedded histories and exact-compare the reconciliation report."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_RECONCILIATION_BYTES:
        raise GovernancePolicyLifecycleAuditReconciliationError(
            "payload must be non-empty bytes within size limit"
        )
    try:
        report = json.loads(payload.decode("utf-8", errors="strict"),
                            object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
        required = {
            "format", "schema_version", "left_history_b64", "right_history_b64",
            "left_history_digest", "right_history_digest", "left_stream_id",
            "right_stream_id", "left_generation", "right_generation",
            "same_decision_scope", "disposition", "common_prefix_generations",
            "left_history_head", "right_history_head", "external_custody_authenticated",
            "trusted_time_established", "history_completeness_established",
            "authoritative_device_selected", "automatic_merge_performed",
            "recovery_authorized", "recovery_executed", "limitations",
            "reconciliation_digest",
        }
        if not isinstance(report, dict) or set(report) != required:
            raise GovernancePolicyLifecycleAuditReconciliationError("report schema mismatch")
        left = base64.b64decode(report["left_history_b64"], validate=True)
        right = base64.b64decode(report["right_history_b64"], validate=True)
        expected = canonical_json(_build_projection(left, right)).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, binascii.Error,
            GovernancePolicyLifecycleAuditHistoryError) as exc:
        raise GovernancePolicyLifecycleAuditReconciliationError(
            "invalid embedded reconciliation evidence"
        ) from exc
    if expected != payload:
        raise GovernancePolicyLifecycleAuditReconciliationError(
            "reconciliation report does not replay exactly"
        )
    return {
        "verified": True,
        "disposition": report["disposition"],
        "same_decision_scope": report["same_decision_scope"],
        "left_generation": report["left_generation"],
        "right_generation": report["right_generation"],
        "common_prefix_generations": report["common_prefix_generations"],
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "authoritative_device_selected": False,
        "automatic_merge_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "reconciliation_digest": report["reconciliation_digest"],
    }
