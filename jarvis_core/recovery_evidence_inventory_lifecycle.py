"""Local verification primitives for external archive inventory lifecycle.

Lifecycle records are unkeyed statements. They detect inconsistency relative to
a caller-retained prior record, but do not authenticate the caller or provide
global monotonicity without an independently trusted retention mechanism.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_archive_inventory import (
    verify_recovery_evidence_archive_inventory,
)

LIFECYCLE_FORMAT = "jarvis-recovery-evidence-archive-inventory-lifecycle"
LIFECYCLE_SCHEMA_VERSION = "0.1"


class RecoveryEvidenceInventoryLifecycleError(ValueError):
    """Inventory lifecycle record or transition is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed
    except ValueError:
        return None


def build_inventory_lifecycle_record(
    inventory: dict,
    *,
    generation: int,
    previous_lifecycle_digest: str | None = None,
) -> dict:
    """Create an initial or next lifecycle record for a validated inventory."""
    if not verify_recovery_evidence_archive_inventory(inventory):
        raise RecoveryEvidenceInventoryLifecycleError("inventory is invalid")
    if type(generation) is not int or generation < 1:
        raise RecoveryEvidenceInventoryLifecycleError("generation must be a positive integer")
    if generation == 1:
        if previous_lifecycle_digest is not None:
            raise RecoveryEvidenceInventoryLifecycleError("initial generation cannot have a predecessor")
    elif not _valid_digest(previous_lifecycle_digest):
        raise RecoveryEvidenceInventoryLifecycleError("later generations require a predecessor digest")
    body = {
        "format": LIFECYCLE_FORMAT,
        "schema_version": LIFECYCLE_SCHEMA_VERSION,
        "repository_instance_id": inventory["repository_instance_id"],
        "generation": generation,
        "previous_lifecycle_digest": previous_lifecycle_digest,
        "inventory_digest": inventory["inventory_digest"],
        "created_at": inventory["created_at"],
        "entry_count": inventory["entry_count"],
        "correlation_ids": list(inventory["correlation_ids"]),
        "head_digest": inventory["head_digest"],
        "chain_digest": inventory["chain_digest"],
    }
    return {**body, "lifecycle_digest": _digest(body)}


def verify_inventory_lifecycle_record(record: dict) -> bool:
    if not isinstance(record, dict) or set(record) != {
        "format", "schema_version", "repository_instance_id", "generation",
        "previous_lifecycle_digest", "inventory_digest", "created_at",
        "entry_count", "correlation_ids", "head_digest", "chain_digest",
        "lifecycle_digest",
    }:
        return False
    try:
        if record["format"] != LIFECYCLE_FORMAT or record["schema_version"] != LIFECYCLE_SCHEMA_VERSION:
            return False
        if not isinstance(record["repository_instance_id"], str) or not record["repository_instance_id"].strip():
            return False
        if type(record["generation"]) is not int or record["generation"] < 1:
            return False
        previous = record["previous_lifecycle_digest"]
        if record["generation"] == 1:
            if previous is not None:
                return False
        elif not _valid_digest(previous):
            return False
        if not _valid_digest(record["inventory_digest"]) or not _valid_digest(record["chain_digest"]):
            return False
        if record["head_digest"] is not None and not _valid_digest(record["head_digest"]):
            return False
        if _timestamp(record["created_at"]) is None:
            return False
        ids = record["correlation_ids"]
        if not isinstance(ids, list) or any(not isinstance(item, str) or not item for item in ids):
            return False
        if ids != sorted(ids) or len(ids) != len(set(ids)):
            return False
        if type(record["entry_count"]) is not int or record["entry_count"] != len(ids):
            return False
        body = {key: value for key, value in record.items() if key != "lifecycle_digest"}
        return record["lifecycle_digest"] == _digest(body)
    except (KeyError, TypeError, ValueError):
        return False


def verify_inventory_lifecycle_transition(previous: dict, current: dict) -> bool:
    """Check one locally supplied transition; caller must authenticate prior record."""
    if not verify_inventory_lifecycle_record(previous) or not verify_inventory_lifecycle_record(current):
        return False
    try:
        if current["repository_instance_id"] != previous["repository_instance_id"]:
            return False
        if current["generation"] != previous["generation"] + 1:
            return False
        if current["previous_lifecycle_digest"] != previous["lifecycle_digest"]:
            return False
        previous_time = _timestamp(previous["created_at"])
        current_time = _timestamp(current["created_at"])
        if previous_time is None or current_time is None or current_time < previous_time:
            return False
        if not set(previous["correlation_ids"]).issubset(set(current["correlation_ids"])):
            return False
        if current["entry_count"] < previous["entry_count"]:
            return False
        return True
    except (KeyError, TypeError):
        return False


def audit_inventory_lifecycle_history(
    records: list[dict],
    *,
    expected_head_digest: str | None = None,
    expected_generation: int | None = None,
) -> dict:
    """Audit ordered history and optionally compare it to a caller-retained head/generation."""
    if not isinstance(records, list):
        raise TypeError("records must be a list")
    verified = []
    errors = []
    previous = None
    for index, record in enumerate(records):
        if not verify_inventory_lifecycle_record(record):
            errors.append({"index": index, "reason": "INVALID_RECORD"})
            continue
        if previous is None:
            if record["generation"] != 1:
                errors.append({"index": index, "reason": "MISSING_INITIAL_GENERATION"})
                continue
        elif not verify_inventory_lifecycle_transition(previous, record):
            errors.append({"index": index, "reason": "INVALID_TRANSITION"})
            continue
        verified.append(record["lifecycle_digest"])
        previous = record
    actual_head = None if previous is None else previous["lifecycle_digest"]
    actual_generation = None if previous is None else previous["generation"]
    if expected_head_digest is not None and (
        not _valid_digest(expected_head_digest) or actual_head != expected_head_digest
    ):
        errors.append({"index": None, "reason": "EXPECTED_HEAD_MISMATCH"})
    if expected_generation is not None and (
        type(expected_generation) is not int or expected_generation < 1
        or actual_generation != expected_generation
    ):
        errors.append({"index": None, "reason": "EXPECTED_GENERATION_MISMATCH"})
    return {
        "format": "jarvis-recovery-evidence-archive-inventory-lifecycle-audit",
        "schema_version": LIFECYCLE_SCHEMA_VERSION,
        "record_count": len(records),
        "verified_count": len(verified),
        "rejected_count": len(errors),
        "verified_lifecycle_digests": verified,
        "errors": errors,
        "head_digest": actual_head,
        "generation": actual_generation,
        "complete": bool(records) and not errors and len(verified) == len(records),
        "limitations": [
            "history completeness depends on caller-supplied ordered records",
            "unkeyed lifecycle digests do not authenticate records or provide anti-rollback",
            "a missing tail is detectable only against an independently retained expected head",
        ],
    }


def _valid_digest(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    encoded = value[7:]
    return len(encoded) == 64 and all(char in "0123456789abcdef" for char in encoded)
