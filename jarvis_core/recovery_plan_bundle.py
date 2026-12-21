"""Canonical export/import and live-snapshot binding for recovery plans.

The digest detects accidental corruption only. It is not a signature, trusted
timestamp, anti-rollback anchor, or authorization to execute a plan.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.monotonic_reference_recovery_coordinator import (
    CoordinatedRecoveryDisposition,
    CoordinatedRecoveryItem,
    CoordinatedRecoveryPlan,
)
from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.reference_operation_recovery import (
    ReferenceOperationRecoveryAction,
    ReferenceOperationRecoveryPlan,
)

BUNDLE_FORMAT = "jarvis-monotonic-reference-recovery-plan"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 1_048_576


@dataclass(frozen=True)
class ImportedRecoveryPlan:
    plan: CoordinatedRecoveryPlan
    plan_digest: str


def _plan_payload(plan: CoordinatedRecoveryPlan) -> dict:
    if not isinstance(plan, CoordinatedRecoveryPlan):
        raise ReferenceRejected("recovery plan has an unsupported type")
    if (
        type(plan.scanned_count) is not int or plan.scanned_count < 0
        or type(plan.actionable_count) is not int or plan.actionable_count < 0
        or type(plan.review_count) is not int or plan.review_count < 0
        or plan.scanned_count != len(plan.items)
        or plan.actionable_count + plan.review_count != plan.scanned_count
    ):
        raise ReferenceRejected("recovery plan aggregate counts are inconsistent")
    items = []
    seen = set()
    actionable = 0
    for item in plan.items:
        if not isinstance(item, CoordinatedRecoveryItem):
            raise ReferenceRejected("recovery plan item has an unsupported type")
        if (
            not isinstance(item.operation_id, str) or not item.operation_id
            or not isinstance(item.request_digest, str) or not item.request_digest
            or item.operation_id in seen
            or type(item.observation_count) is not int or item.observation_count < 0
            or (item.historically_verified_count is not None and (
                type(item.historically_verified_count) is not int or item.historically_verified_count < 0
            ))
            or (item.historically_rejected_count is not None and (
                type(item.historically_rejected_count) is not int or item.historically_rejected_count < 0
            ))
        ):
            raise ReferenceRejected("recovery plan item fields are invalid")
        seen.add(item.operation_id)
        if not isinstance(item.disposition, CoordinatedRecoveryDisposition):
            raise ReferenceRejected("recovery plan disposition is invalid")
        recovery = item.recovery_plan
        if recovery is None:
            if item.disposition in {
                CoordinatedRecoveryDisposition.READY_FOR_MARK_AND_SUBMIT,
                CoordinatedRecoveryDisposition.STATUS_LOOKUP_REQUIRED,
            }:
                raise ReferenceRejected("actionable disposition requires a recovery plan")
            action_payload = None
        else:
            if not isinstance(recovery, ReferenceOperationRecoveryPlan):
                raise ReferenceRejected("recovery action has an unsupported type")
            if (
                recovery.operation_id != item.operation_id
                or recovery.request_digest != item.request_digest
                or recovery.verified_response is not None
            ):
                raise ReferenceRejected("recovery action binding or verification state is invalid")
            expected_action = (
                ReferenceOperationRecoveryAction.MARK_ATTEMPTED_THEN_SUBMIT_EXACT_REQUEST
                if item.disposition is CoordinatedRecoveryDisposition.READY_FOR_MARK_AND_SUBMIT
                else ReferenceOperationRecoveryAction.QUERY_STATUS_FOR_SAME_OPERATION
                if item.disposition is CoordinatedRecoveryDisposition.STATUS_LOOKUP_REQUIRED
                else None
            )
            if expected_action is None or recovery.action is not expected_action:
                raise ReferenceRejected("recovery action does not match its disposition")
            actionable += 1
            action_payload = {
                "action": recovery.action.value,
                "operation_id": recovery.operation_id,
                "request_digest": recovery.request_digest,
                "verified_response": None,
            }
        items.append({
            "operation_id": item.operation_id,
            "request_digest": item.request_digest,
            "disposition": item.disposition.value,
            "recovery_plan": action_payload,
            "observation_count": item.observation_count,
            "historically_verified_count": item.historically_verified_count,
            "historically_rejected_count": item.historically_rejected_count,
        })
    if actionable != plan.actionable_count:
        raise ReferenceRejected("recovery plan actionable count does not match items")
    return {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "scanned_count": plan.scanned_count,
        "actionable_count": plan.actionable_count,
        "review_count": plan.review_count,
        "items": items,
    }


def export_recovery_plan_bundle(plan: CoordinatedRecoveryPlan) -> bytes:
    """Export a deterministic canonical bundle with an unkeyed corruption digest."""
    body = {
        "format": BUNDLE_FORMAT,
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "plan": _plan_payload(plan),
    }
    body["plan_digest"] = sha256_digest(canonical_json(body).encode("utf-8"))
    payload = canonical_json(body).encode("utf-8")
    if len(payload) > MAX_BUNDLE_BYTES:
        raise ReferenceRejected("recovery plan bundle exceeds size limit")
    return payload


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def import_recovery_plan_bundle(payload: bytes) -> ImportedRecoveryPlan:
    """Strictly parse a canonical bundle; does not authenticate its producer."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise ReferenceRejected("recovery plan bundle payload is invalid")
    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        if canonical_json(decoded).encode("utf-8") != payload:
            raise ValueError("bundle is not canonical JSON")
        if not isinstance(decoded, dict) or set(decoded) != {
            "format", "schema_version", "plan", "plan_digest",
        }:
            raise ValueError("bundle fields are invalid")
        if decoded["format"] != BUNDLE_FORMAT or decoded["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise ValueError("unsupported bundle format or schema")
        digest = decoded["plan_digest"]
        body = {key: value for key, value in decoded.items() if key != "plan_digest"}
        if not isinstance(digest, str) or digest != sha256_digest(
            canonical_json(body).encode("utf-8")
        ):
            raise ValueError("bundle digest mismatch")
        raw_plan = decoded["plan"]
        if not isinstance(raw_plan, dict) or set(raw_plan) != {
            "schema_version", "scanned_count", "actionable_count", "review_count", "items",
        } or raw_plan["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise ValueError("plan payload fields are invalid")
        items = raw_plan["items"]
        if not isinstance(items, list):
            raise ValueError("plan items must be a list")
        reconstructed = []
        for raw in items:
            if not isinstance(raw, dict) or set(raw) != {
                "operation_id", "request_digest", "disposition", "recovery_plan",
                "observation_count", "historically_verified_count", "historically_rejected_count",
            }:
                raise ValueError("plan item fields are invalid")
            disposition = CoordinatedRecoveryDisposition(raw["disposition"])
            raw_action = raw["recovery_plan"]
            recovery = None
            if raw_action is not None:
                if not isinstance(raw_action, dict) or set(raw_action) != {
                    "action", "operation_id", "request_digest", "verified_response",
                } or raw_action["verified_response"] is not None:
                    raise ValueError("recovery action payload is invalid")
                recovery = ReferenceOperationRecoveryPlan(
                    action=ReferenceOperationRecoveryAction(raw_action["action"]),
                    operation_id=raw_action["operation_id"],
                    request_digest=raw_action["request_digest"],
                    verified_response=None,
                )
            reconstructed.append(CoordinatedRecoveryItem(
                operation_id=raw["operation_id"],
                request_digest=raw["request_digest"],
                disposition=disposition,
                recovery_plan=recovery,
                observation_count=raw["observation_count"],
                historically_verified_count=raw["historically_verified_count"],
                historically_rejected_count=raw["historically_rejected_count"],
            ))
        plan = CoordinatedRecoveryPlan(
            items=tuple(reconstructed),
            scanned_count=raw_plan["scanned_count"],
            actionable_count=raw_plan["actionable_count"],
            review_count=raw_plan["review_count"],
        )
        # Re-run all strict semantic and aggregate checks after reconstruction.
        if _plan_payload(plan) != raw_plan:
            raise ValueError("reconstructed plan differs from serialized plan")
        return ImportedRecoveryPlan(plan=plan, plan_digest=digest)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError, KeyError) as exc:
        raise ReferenceRejected("recovery plan bundle is malformed or inconsistent") from exc


def verify_recovery_plan_bundle_against_current(
    payload: bytes,
    current_plan: CoordinatedRecoveryPlan,
) -> bool:
    """Require exact equality with a freshly recomputed local plan snapshot.

    This rejects stale or altered plans relative to the supplied current scan.
    It cannot establish that the local stores themselves are complete or
    rollback-resistant; those require an independent retained reference.
    """
    imported = import_recovery_plan_bundle(payload)
    return export_recovery_plan_bundle(imported.plan) == export_recovery_plan_bundle(current_plan)
