"""Canonical external inventory envelope for recovery-evidence archive history.

The envelope is portable inventory data, not an authenticated trust anchor.
Callers must retain and authenticate it outside the archive's failure domain.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_archive_chain import (
    CHAIN_FORMAT,
    CHAIN_SCHEMA_VERSION,
    verify_recovery_evidence_archive_chain,
)

INVENTORY_FORMAT = "jarvis-recovery-evidence-archive-inventory"
INVENTORY_SCHEMA_VERSION = "0.1"
MAX_INVENTORY_BYTES = 1_048_576


class RecoveryEvidenceInventoryError(ValueError):
    """External archive inventory is malformed or inconsistent."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise RecoveryEvidenceInventoryError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str):
    raise RecoveryEvidenceInventoryError("non-finite JSON numbers are forbidden")


def _validate_timestamp(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


def build_recovery_evidence_archive_inventory(
    chain: dict,
    *,
    repository_instance_id: str,
    created_at: str,
) -> dict:
    """Build a deterministic inventory statement around a verified chain."""
    if not verify_recovery_evidence_archive_chain(chain):
        raise RecoveryEvidenceInventoryError("archive chain is invalid")
    if not isinstance(repository_instance_id, str) or not repository_instance_id.strip():
        raise RecoveryEvidenceInventoryError("repository_instance_id must be non-empty")
    if not _validate_timestamp(created_at):
        raise RecoveryEvidenceInventoryError("created_at must be timezone-aware ISO-8601")
    ids = [entry["payload"]["correlation_id"] for entry in chain["entries"]]
    body = {
        "format": INVENTORY_FORMAT,
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "chain_format": CHAIN_FORMAT,
        "chain_schema_version": CHAIN_SCHEMA_VERSION,
        "repository_instance_id": repository_instance_id,
        "created_at": created_at,
        "entry_count": chain["entry_count"],
        "correlation_ids": ids,
        "head_digest": chain["head_digest"],
        "chain_digest": chain["chain_digest"],
    }
    return {**body, "inventory_digest": _digest(body)}


def verify_recovery_evidence_archive_inventory(
    inventory: dict,
    *,
    expected_repository_instance_id: str | None = None,
    expected_inventory_digest: str | None = None,
) -> bool:
    """Verify inventory shape, canonical digest, and optional caller-held identity/digest."""
    if not isinstance(inventory, dict) or set(inventory) != {
        "format", "schema_version", "chain_format", "chain_schema_version",
        "repository_instance_id", "created_at", "entry_count", "correlation_ids",
        "head_digest", "chain_digest", "inventory_digest",
    }:
        return False
    try:
        if inventory["format"] != INVENTORY_FORMAT:
            return False
        if inventory["schema_version"] != INVENTORY_SCHEMA_VERSION:
            return False
        if inventory["chain_format"] != CHAIN_FORMAT:
            return False
        if inventory["chain_schema_version"] != CHAIN_SCHEMA_VERSION:
            return False
        if not isinstance(inventory["repository_instance_id"], str) or not inventory["repository_instance_id"].strip():
            return False
        if not _validate_timestamp(inventory["created_at"]):
            return False
        ids = inventory["correlation_ids"]
        if not isinstance(ids, list) or any(not isinstance(item, str) or not item for item in ids):
            return False
        if ids != sorted(ids) or len(ids) != len(set(ids)):
            return False
        if type(inventory["entry_count"]) is not int or inventory["entry_count"] != len(ids):
            return False
        head = inventory["head_digest"]
        if head is not None and not _is_sha256_digest(head):
            return False
        if not _is_sha256_digest(inventory["chain_digest"]):
            return False
        body = {key: value for key, value in inventory.items() if key != "inventory_digest"}
        if inventory["inventory_digest"] != _digest(body):
            return False
        if expected_repository_instance_id is not None and (
            inventory["repository_instance_id"] != expected_repository_instance_id
        ):
            return False
        if expected_inventory_digest is not None and (
            inventory["inventory_digest"] != expected_inventory_digest
        ):
            return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def _is_sha256_digest(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    encoded = value[7:]
    return len(encoded) == 64 and all(char in "0123456789abcdef" for char in encoded)


def verify_archive_chain_against_inventory(chain: dict, inventory: dict) -> bool:
    """Verify the full chain against the inventory's scope, IDs, head, and digest."""
    if not verify_recovery_evidence_archive_inventory(inventory):
        return False
    if not verify_recovery_evidence_archive_chain(
        chain,
        expected_head_digest=inventory["head_digest"],
        expected_correlation_ids=inventory["correlation_ids"],
    ):
        return False
    return (
        chain["entry_count"] == inventory["entry_count"]
        and chain["head_digest"] == inventory["head_digest"]
        and chain["chain_digest"] == inventory["chain_digest"]
    )


def export_recovery_evidence_archive_inventory(inventory: dict) -> bytes:
    """Serialize a validated inventory into canonical bounded UTF-8 JSON."""
    if not verify_recovery_evidence_archive_inventory(inventory):
        raise RecoveryEvidenceInventoryError("inventory failed validation")
    payload = canonical_json(inventory).encode("utf-8")
    if len(payload) > MAX_INVENTORY_BYTES:
        raise RecoveryEvidenceInventoryError("inventory exceeds size limit")
    return payload


def import_recovery_evidence_archive_inventory(payload: bytes) -> dict:
    """Strictly parse canonical inventory JSON; parsing does not authenticate it."""
    if not isinstance(payload, bytes) or not payload:
        raise RecoveryEvidenceInventoryError("inventory payload must be non-empty bytes")
    if len(payload) > MAX_INVENTORY_BYTES:
        raise RecoveryEvidenceInventoryError("inventory exceeds size limit")
    try:
        decoded = payload.decode("utf-8", errors="strict")
        inventory = json.loads(
            decoded,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RecoveryEvidenceInventoryError("inventory is not valid UTF-8 JSON") from exc
    if not isinstance(inventory, dict) or not verify_recovery_evidence_archive_inventory(inventory):
        raise RecoveryEvidenceInventoryError("inventory schema or digest is invalid")
    if canonical_json(inventory).encode("utf-8") != payload:
        raise RecoveryEvidenceInventoryError("inventory JSON is not canonical")
    return inventory
