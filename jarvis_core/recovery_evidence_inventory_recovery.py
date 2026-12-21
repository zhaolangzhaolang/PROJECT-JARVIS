"""Read-only audit and recovery classification for inventory lifecycle history.

This module compares caller-supplied local/backup histories with an independently
retained expected head. It never restores data, writes storage, or authenticates
the external reference supplied by its caller.
"""
from __future__ import annotations

from jarvis_core.recovery_evidence_inventory_lifecycle import (
    audit_inventory_lifecycle_history,
    verify_inventory_lifecycle_record,
)

AUDIT_FORMAT = "jarvis-recovery-evidence-inventory-recovery-audit"
AUDIT_SCHEMA_VERSION = "0.1"

HEALTHY = "HEALTHY"
LOCAL_BEHIND_EXPECTED = "LOCAL_BEHIND_EXPECTED"
LOCAL_AHEAD_EXPECTED = "LOCAL_AHEAD_EXPECTED"
FORK_OR_REWRITE = "FORK_OR_REWRITE"
SCOPE_MISMATCH = "SCOPE_MISMATCH"
INVALID_LOCAL_HISTORY = "INVALID_LOCAL_HISTORY"
INVALID_BACKUP_HISTORY = "INVALID_BACKUP_HISTORY"
BACKUP_BEHIND_EXPECTED = "BACKUP_BEHIND_EXPECTED"
BACKUP_AHEAD_EXPECTED = "BACKUP_AHEAD_EXPECTED"
BACKUP_FORK_OR_REWRITE = "BACKUP_FORK_OR_REWRITE"
REFERENCE_UNAVAILABLE = "REFERENCE_UNAVAILABLE"


def _verified_history(records, repository_instance_id):
    if not isinstance(records, (list, tuple)):
        return None, "history must be a list or tuple"
    normalized = list(records)
    if any(not verify_inventory_lifecycle_record(item) for item in normalized):
        return None, "one or more lifecycle records are invalid"
    if any(item["repository_instance_id"] != repository_instance_id for item in normalized):
        return None, "repository instance scope mismatch"
    report = audit_inventory_lifecycle_history(normalized)
    if normalized and not report["complete"]:
        return None, "ordered lifecycle history is incomplete or inconsistent"
    if not normalized:
        return None, "history is empty"
    return normalized, None


def _compare_to_reference(records, expected_head_digest, expected_generation):
    actual = records[-1]
    generation = actual["generation"]
    if generation < expected_generation:
        return LOCAL_BEHIND_EXPECTED
    if generation > expected_generation:
        return LOCAL_AHEAD_EXPECTED
    if actual["lifecycle_digest"] != expected_head_digest:
        return FORK_OR_REWRITE
    return HEALTHY


def audit_inventory_lifecycle_recovery(
    local_records,
    *,
    repository_instance_id: str,
    expected_head_digest: str | None,
    expected_generation: int | None,
    backup_records=None,
) -> dict:
    """Classify local and optional backup histories against a caller-retained head.

    expected_head_digest/generation must come from a source independently
    retained and authenticated by the caller; this function does not authenticate
    those values or prove their freshness.
    """
    if not isinstance(repository_instance_id, str) or not repository_instance_id.strip():
        raise ValueError("repository_instance_id must be non-empty")
    if expected_head_digest is None or expected_generation is None:
        reference_status = REFERENCE_UNAVAILABLE
        valid_reference = False
    else:
        valid_reference = (
            isinstance(expected_head_digest, str)
            and expected_head_digest.startswith("sha256:")
            and len(expected_head_digest) == 71
            and all(ch in "0123456789abcdef" for ch in expected_head_digest[7:])
            and type(expected_generation) is int
            and expected_generation >= 1
        )
        reference_status = "AVAILABLE" if valid_reference else REFERENCE_UNAVAILABLE
    if not valid_reference:
        expected_head_digest = None
        expected_generation = None

    local, local_error = _verified_history(local_records, repository_instance_id)
    if local_error == "repository instance scope mismatch":
        local_status = SCOPE_MISMATCH
    elif local_error:
        local_status = INVALID_LOCAL_HISTORY
    elif not valid_reference:
        local_status = REFERENCE_UNAVAILABLE
    else:
        local_status = _compare_to_reference(local, expected_head_digest, expected_generation)

    backup_status = None
    backup_error = None
    backup_head = None
    if backup_records is not None:
        backup, backup_error = _verified_history(backup_records, repository_instance_id)
        if backup_error == "repository instance scope mismatch":
            backup_status = SCOPE_MISMATCH
        elif backup_error:
            backup_status = INVALID_BACKUP_HISTORY
        elif not valid_reference:
            backup_status = REFERENCE_UNAVAILABLE
        else:
            comparison = _compare_to_reference(backup, expected_head_digest, expected_generation)
            backup_status = {
                LOCAL_BEHIND_EXPECTED: BACKUP_BEHIND_EXPECTED,
                LOCAL_AHEAD_EXPECTED: BACKUP_AHEAD_EXPECTED,
                FORK_OR_REWRITE: BACKUP_FORK_OR_REWRITE,
            }.get(comparison, comparison)
            backup_head = backup[-1]["lifecycle_digest"]

    if local is not None:
        local_head = local[-1]["lifecycle_digest"]
        local_generation = local[-1]["generation"]
    else:
        local_head = None
        local_generation = None

    if local_status == HEALTHY:
        disposition = HEALTHY
        recommendation = "No recovery action indicated; preserve the independently retained reference."
    elif local_status == LOCAL_BEHIND_EXPECTED:
        if backup_status == HEALTHY:
            disposition = LOCAL_BEHIND_EXPECTED
            recommendation = "Review the verified backup history; do not overwrite local data automatically."
        else:
            disposition = LOCAL_BEHIND_EXPECTED
            recommendation = "Quarantine automatic writes and obtain a trusted recovery source for review."
    elif local_status == LOCAL_AHEAD_EXPECTED:
        disposition = LOCAL_AHEAD_EXPECTED
        recommendation = "Treat the newer local history as unanchored; investigate before accepting or advancing the reference."
    elif local_status == FORK_OR_REWRITE:
        disposition = FORK_OR_REWRITE
        recommendation = "Stop lifecycle updates and investigate the same-generation digest conflict."
    elif local_status == SCOPE_MISMATCH:
        disposition = SCOPE_MISMATCH
        recommendation = "Reject this history for the requested repository scope."
    elif local_status == INVALID_LOCAL_HISTORY:
        disposition = INVALID_LOCAL_HISTORY
        recommendation = "Reject the local history and preserve it for forensic review."
    else:
        disposition = REFERENCE_UNAVAILABLE
        recommendation = "Do not infer freshness or anti-rollback status without an authenticated retained reference."

    return {
        "format": AUDIT_FORMAT,
        "schema_version": AUDIT_SCHEMA_VERSION,
        "repository_instance_id": repository_instance_id,
        "reference_status": reference_status,
        "expected_generation": expected_generation,
        "expected_head_digest": expected_head_digest,
        "local_status": local_status,
        "local_generation": local_generation,
        "local_head_digest": local_head,
        "backup_status": backup_status,
        "backup_head_digest": backup_head,
        "backup_error": backup_error,
        "disposition": disposition,
        "recommendation": recommendation,
        "recovery_executed": False,
        "external_reference_authenticated_by_engine": False,
        "limitations": [
            "the caller must authenticate and freshness-check the retained reference",
            "unkeyed lifecycle digests do not prove authorship or trusted time",
            "this report classifies evidence only and never restores or mutates data",
            "local and backup histories can both be rewritten without an independent retained reference",
        ],
    }
