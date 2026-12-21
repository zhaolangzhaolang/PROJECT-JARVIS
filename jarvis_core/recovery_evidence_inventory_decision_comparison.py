"""Read-only comparison of two inventory recovery decision bundles."""
from __future__ import annotations

from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    import_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_lifecycle import (
    verify_inventory_lifecycle_record,
    verify_inventory_lifecycle_transition,
)
from jarvis_core.provenance import canonical_json, sha256_digest

COMPARISON_FORMAT = "jarvis-recovery-evidence-inventory-decision-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"

IDENTICAL = "IDENTICAL"
PROGRESSION = "PROGRESSION"
REGRESSION = "REGRESSION"
DIVERGENCE = "DIVERGENCE"
SCOPE_MISMATCH = "SCOPE_MISMATCH"
REFERENCE_CONFLICT = "REFERENCE_CONFLICT"
INVALID_EVIDENCE = "INVALID_EVIDENCE"


class InventoryDecisionComparisonError(ValueError):
    """Decision bundles cannot be compared."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _history_state(records, repository_instance_id):
    if not isinstance(records, list) or not records:
        return None, "history is empty or malformed"
    previous = None
    digests = []
    for record in records:
        if not verify_inventory_lifecycle_record(record):
            return None, "history contains an invalid lifecycle record"
        if record["repository_instance_id"] != repository_instance_id:
            return None, "history repository scope mismatch"
        if previous is None:
            if record["generation"] != 1:
                return None, "history does not begin at generation one"
        elif not verify_inventory_lifecycle_transition(previous, record):
            return None, "history transition is invalid"
        previous = record
        digests.append(record["lifecycle_digest"])
    return {
        "records": records,
        "digests": digests,
        "head": records[-1]["lifecycle_digest"],
        "generation": records[-1]["generation"],
        "correlation_ids": records[-1]["correlation_ids"],
    }, None


def _compare_histories(left_records, right_records, repository_instance_id):
    left, left_error = _history_state(left_records, repository_instance_id)
    right, right_error = _history_state(right_records, repository_instance_id)
    if left_error or right_error:
        return {
            "status": INVALID_EVIDENCE,
            "left_error": left_error,
            "right_error": right_error,
            "left_generation": None if left is None else left["generation"],
            "right_generation": None if right is None else right["generation"],
            "common_prefix_generations": 0,
            "left_only_correlation_ids": [],
            "right_only_correlation_ids": [],
        }

    common = 0
    for left_digest, right_digest in zip(left["digests"], right["digests"]):
        if left_digest != right_digest:
            break
        common += 1

    if common < min(len(left["digests"]), len(right["digests"])):
        status = DIVERGENCE
    elif len(left["digests"]) == len(right["digests"]):
        status = IDENTICAL
    elif len(left["digests"]) < len(right["digests"]):
        status = REGRESSION
    else:
        status = PROGRESSION

    left_ids = set(left["correlation_ids"])
    right_ids = set(right["correlation_ids"])
    return {
        "status": status,
        "left_error": None,
        "right_error": None,
        "left_generation": left["generation"],
        "right_generation": right["generation"],
        "common_prefix_generations": common,
        "left_only_correlation_ids": sorted(left_ids - right_ids),
        "right_only_correlation_ids": sorted(right_ids - left_ids),
        "left_head_digest": left["head"],
        "right_head_digest": right["head"],
    }


def compare_inventory_recovery_decision_bundles(
    left_payload: bytes,
    right_payload: bytes,
) -> dict:
    """Compare two strict decision bundles without mutating stores or trusting their references."""
    try:
        left_bundle = import_inventory_recovery_decision_bundle(left_payload)
        right_bundle = import_inventory_recovery_decision_bundle(right_payload)
    except (TypeError, ValueError) as exc:
        raise InventoryDecisionComparisonError("one or both decision bundles are invalid") from exc

    left_repo = left_bundle["repository_instance_id"]
    right_repo = right_bundle["repository_instance_id"]
    if left_repo != right_repo:
        body = {
            "format": COMPARISON_FORMAT,
            "schema_version": COMPARISON_SCHEMA_VERSION,
            "disposition": SCOPE_MISMATCH,
            "repository_instance_ids": {"left": left_repo, "right": right_repo},
            "local_history": None,
            "backup_history": None,
            "external_reference_status": "NOT_COMPARABLE",
            "limitations": [
                "different repository scopes cannot be compared as one lifecycle",
                "bundle references and histories are not authenticated by this comparison",
                "comparison is read-only and does not authorize or execute recovery",
            ],
        }
        return {**body, "comparison_digest": _digest(body)}

    local = _compare_histories(
        left_bundle["local_records"], right_bundle["local_records"], left_repo,
    )
    left_backup = left_bundle["backup_records"]
    right_backup = right_bundle["backup_records"]
    if left_backup is None or right_backup is None:
        backup = None
    else:
        backup = _compare_histories(left_backup, right_backup, left_repo)

    left_ref = left_bundle["external_reference"]
    right_ref = right_bundle["external_reference"]
    references_equal = left_ref == right_ref
    if not references_equal:
        reference_status = "REFERENCE_CONFLICT"
    else:
        reference_status = "MATCH"

    if local["status"] in (INVALID_EVIDENCE, DIVERGENCE):
        disposition = local["status"]
    elif backup is not None and backup["status"] in (INVALID_EVIDENCE, DIVERGENCE):
        disposition = backup["status"]
    elif not references_equal:
        disposition = REFERENCE_CONFLICT
    else:
        disposition = local["status"]

    body = {
        "format": COMPARISON_FORMAT,
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "disposition": disposition,
        "repository_instance_id": left_repo,
        "left_bundle_digest": left_bundle["bundle_digest"],
        "right_bundle_digest": right_bundle["bundle_digest"],
        "local_history": local,
        "backup_history": backup,
        "external_reference_status": reference_status,
        "left_audit_disposition": left_bundle["audit"]["disposition"],
        "right_audit_disposition": right_bundle["audit"]["disposition"],
        "limitations": [
            "comparison covers only histories included in the two supplied bundles",
            "unkeyed bundle and lifecycle digests do not authenticate authorship or trusted time",
            "external reference assertions are compared for equality but are not authenticated or freshness-checked",
            "backup provenance is not independently established by this comparison",
            "this report is diagnostic only and does not restore, mutate, authorize, or execute recovery",
        ],
    }
    return {**body, "comparison_digest": _digest(body)}


def verify_inventory_recovery_decision_comparison(
    left_payload: bytes,
    right_payload: bytes,
    report: dict,
) -> bool:
    if not isinstance(report, dict) or "comparison_digest" not in report:
        return False
    try:
        expected = compare_inventory_recovery_decision_bundles(left_payload, right_payload)
        return report == expected
    except (TypeError, ValueError):
        return False
