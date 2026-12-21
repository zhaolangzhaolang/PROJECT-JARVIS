"""Canonical, replayable decision bundle for inventory lifecycle recovery audits.

The bundle packages caller-supplied histories, external-reference assertions,
and the deterministic read-only audit projection. It does not authenticate the
reference, prove freshness, restore data, or authorize recovery.
"""
from __future__ import annotations

import json
from typing import Any

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_inventory_recovery import (
    audit_inventory_lifecycle_recovery,
)

BUNDLE_FORMAT = "jarvis-recovery-evidence-inventory-decision-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 2 * 1024 * 1024


class InventoryDecisionBundleError(ValueError):
    """Inventory recovery decision bundle is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _audit(
    local_records,
    backup_records,
    repository_instance_id,
    expected_head_digest,
    expected_generation,
):
    return audit_inventory_lifecycle_recovery(
        local_records,
        repository_instance_id=repository_instance_id,
        expected_head_digest=expected_head_digest,
        expected_generation=expected_generation,
        backup_records=backup_records,
    )


def build_inventory_recovery_decision_bundle(
    local_records,
    *,
    repository_instance_id: str,
    expected_head_digest: str | None,
    expected_generation: int | None,
    backup_records=None,
) -> dict:
    if not isinstance(repository_instance_id, str) or not repository_instance_id.strip():
        raise InventoryDecisionBundleError("repository_instance_id must be non-empty")
    if not isinstance(local_records, (list, tuple)):
        raise InventoryDecisionBundleError("local_records must be a list or tuple")
    if backup_records is not None and not isinstance(backup_records, (list, tuple)):
        raise InventoryDecisionBundleError("backup_records must be a list, tuple, or None")
    local = list(local_records)
    backup = None if backup_records is None else list(backup_records)
    try:
        audit = _audit(
            local, backup, repository_instance_id,
            expected_head_digest, expected_generation,
        )
        body = {
            "format": BUNDLE_FORMAT,
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "repository_instance_id": repository_instance_id,
            "local_records": local,
            "backup_records": backup,
            "external_reference": {
                "expected_head_digest": expected_head_digest,
                "expected_generation": expected_generation,
            },
            "audit": audit,
        }
        bundle = {**body, "bundle_digest": _digest(body)}
        encoded = canonical_json(bundle).encode("utf-8")
        if len(encoded) > MAX_BUNDLE_BYTES:
            raise InventoryDecisionBundleError("decision bundle exceeds size limit")
        return bundle
    except (TypeError, ValueError, KeyError) as exc:
        if isinstance(exc, InventoryDecisionBundleError):
            raise
        raise InventoryDecisionBundleError("unable to build decision bundle") from exc


def verify_inventory_recovery_decision_bundle(bundle: dict) -> bool:
    if not isinstance(bundle, dict) or set(bundle) != {
        "format", "schema_version", "repository_instance_id",
        "local_records", "backup_records", "external_reference",
        "audit", "bundle_digest",
    }:
        return False
    try:
        if bundle["format"] != BUNDLE_FORMAT or bundle["schema_version"] != BUNDLE_SCHEMA_VERSION:
            return False
        if not isinstance(bundle["repository_instance_id"], str) or not bundle["repository_instance_id"].strip():
            return False
        if not isinstance(bundle["local_records"], list):
            return False
        if bundle["backup_records"] is not None and not isinstance(bundle["backup_records"], list):
            return False
        reference = bundle["external_reference"]
        if not isinstance(reference, dict) or set(reference) != {
            "expected_head_digest", "expected_generation",
        }:
            return False
        expected_head = reference["expected_head_digest"]
        expected_generation = reference["expected_generation"]
        if expected_head is not None and not isinstance(expected_head, str):
            return False
        if expected_generation is not None and type(expected_generation) is not int:
            return False
        expected_audit = _audit(
            bundle["local_records"],
            bundle["backup_records"],
            bundle["repository_instance_id"],
            expected_head,
            expected_generation,
        )
        if bundle["audit"] != expected_audit:
            return False
        body = {key: value for key, value in bundle.items() if key != "bundle_digest"}
        if bundle["bundle_digest"] != _digest(body):
            return False
        return len(canonical_json(bundle).encode("utf-8")) <= MAX_BUNDLE_BYTES
    except (TypeError, ValueError, KeyError):
        return False


def export_inventory_recovery_decision_bundle(bundle: dict) -> bytes:
    if not verify_inventory_recovery_decision_bundle(bundle):
        raise InventoryDecisionBundleError("decision bundle failed verification")
    payload = canonical_json(bundle).encode("utf-8")
    if len(payload) > MAX_BUNDLE_BYTES:
        raise InventoryDecisionBundleError("decision bundle exceeds size limit")
    return payload


def import_inventory_recovery_decision_bundle(payload: bytes) -> dict:
    def reject_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise InventoryDecisionBundleError("duplicate JSON object key")
            result[key] = value
        return result

    def reject_constant(value):
        raise InventoryDecisionBundleError("non-finite JSON number is forbidden")

    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise InventoryDecisionBundleError("payload must be non-empty bounded bytes")
    try:
        decoded = payload.decode("utf-8", errors="strict")
        bundle = json.loads(
            decoded, object_pairs_hook=reject_pairs, parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InventoryDecisionBundleError("payload is not valid UTF-8 JSON") from exc
    if not verify_inventory_recovery_decision_bundle(bundle):
        raise InventoryDecisionBundleError("imported decision bundle failed verification")
    if canonical_json(bundle).encode("utf-8") != payload:
        raise InventoryDecisionBundleError("payload is not canonical JSON")
    return bundle
