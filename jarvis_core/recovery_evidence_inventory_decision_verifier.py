"""Offline verifier and deterministic report for inventory recovery bundles.

This verifier replays the bundle's local audit without trusting its embedded
audit projection. It cannot authenticate external references or establish
freshness; those remain caller responsibilities.
"""
from __future__ import annotations

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    import_inventory_recovery_decision_bundle,
)

REPORT_FORMAT = "jarvis-recovery-evidence-inventory-decision-verification-report"
REPORT_SCHEMA_VERSION = "0.1"


class InventoryDecisionVerificationError(ValueError):
    """Inventory decision bundle could not be independently verified."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def build_inventory_recovery_decision_verification_report(payload: bytes) -> dict:
    """Import and replay a decision bundle, then return a deterministic report."""
    try:
        bundle = import_inventory_recovery_decision_bundle(payload)
    except (TypeError, ValueError) as exc:
        raise InventoryDecisionVerificationError(
            "decision bundle import or replay verification failed"
        ) from exc

    audit = bundle["audit"]
    checks = {
        "bundle_imported": True,
        "bundle_digest_valid": True,
        "local_history_audited": audit["local_status"] not in (
            "INVALID_LOCAL_HISTORY", "SCOPE_MISMATCH",
        ),
        "backup_history_audited": (
            None if bundle["backup_records"] is None
            else audit["backup_status"] not in ("INVALID_BACKUP_HISTORY", "SCOPE_MISMATCH")
        ),
        "audit_projection_replayed": True,
        "external_reference_authenticated": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
    body = {
        "format": REPORT_FORMAT,
        "schema_version": REPORT_SCHEMA_VERSION,
        "repository_instance_id": bundle["repository_instance_id"],
        "source_bundle_digest": bundle["bundle_digest"],
        "disposition": audit["disposition"],
        "local_status": audit["local_status"],
        "backup_status": audit["backup_status"],
        "reference_status": audit["reference_status"],
        "checks": checks,
        "recommendation": audit["recommendation"],
        "limitations": [
            "verification replays only the evidence contained in the supplied bundle",
            "the embedded external reference assertion is not authenticated or freshness-checked",
            "unkeyed digests do not prove authorship, trusted time, or resistance to whole-bundle replacement",
            "this report is diagnostic evidence and does not authorize or execute recovery",
        ],
    }
    return {**body, "report_digest": _digest(body)}


def verify_inventory_recovery_decision_verification_report(
    payload: bytes,
    report: dict,
) -> bool:
    """Rebuild the report from source bytes and require exact deterministic equality."""
    if not isinstance(report, dict) or set(report) != {
        "format", "schema_version", "repository_instance_id",
        "source_bundle_digest", "disposition", "local_status",
        "backup_status", "reference_status", "checks",
        "recommendation", "limitations", "report_digest",
    }:
        return False
    try:
        expected = build_inventory_recovery_decision_verification_report(payload)
        return report == expected
    except (TypeError, ValueError):
        return False
