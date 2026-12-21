"""Read-only reconciliation of multiple inventory recovery decision bundles."""
from __future__ import annotations

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    import_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_decision_comparison import (
    DIVERGENCE,
    IDENTICAL,
    INVALID_EVIDENCE,
    PROGRESSION,
    REFERENCE_CONFLICT,
    REGRESSION,
    SCOPE_MISMATCH,
    compare_inventory_recovery_decision_bundles,
)
from jarvis_core.recovery_evidence_inventory_decision_verifier import (
    build_inventory_recovery_decision_verification_report,
)

RECONCILIATION_FORMAT = "jarvis-recovery-evidence-inventory-reconciliation"
RECONCILIATION_SCHEMA_VERSION = "0.1"

RECONCILED = "RECONCILED"
REVIEW_REQUIRED = "REVIEW_REQUIRED"
QUARANTINE_REQUIRED = "QUARANTINE_REQUIRED"
INCOMPARABLE = "INCOMPARABLE"
INVALID_INPUT = "INVALID_INPUT"


class InventoryEvidenceReconciliationError(ValueError):
    """Inventory evidence set cannot be reconciled."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def reconcile_inventory_recovery_evidence(bundle_payloads) -> dict:
    """Replay each bundle and compare every pair; never choose or restore a source."""
    if not isinstance(bundle_payloads, (list, tuple)) or len(bundle_payloads) < 2:
        raise InventoryEvidenceReconciliationError(
            "at least two decision bundle payloads are required"
        )

    bundles = []
    verifications = []
    for index, payload in enumerate(bundle_payloads):
        try:
            bundle = import_inventory_recovery_decision_bundle(payload)
            verification = build_inventory_recovery_decision_verification_report(payload)
        except (TypeError, ValueError) as exc:
            raise InventoryEvidenceReconciliationError(
                f"decision bundle at index {index} failed strict import or replay"
            ) from exc
        bundles.append(bundle)
        verifications.append(verification)

    repository_ids = sorted({bundle["repository_instance_id"] for bundle in bundles})
    pairwise = []
    for left_index in range(len(bundle_payloads)):
        for right_index in range(left_index + 1, len(bundle_payloads)):
            pairwise.append({
                "left_index": left_index,
                "right_index": right_index,
                "comparison": compare_inventory_recovery_decision_bundles(
                    bundle_payloads[left_index], bundle_payloads[right_index],
                ),
            })

    statuses = [item["comparison"]["disposition"] for item in pairwise]
    if len(repository_ids) > 1 or SCOPE_MISMATCH in statuses:
        disposition = INCOMPARABLE
    elif DIVERGENCE in statuses or INVALID_EVIDENCE in statuses:
        disposition = QUARANTINE_REQUIRED
    elif REFERENCE_CONFLICT in statuses:
        disposition = QUARANTINE_REQUIRED
    elif REGRESSION in statuses:
        disposition = REVIEW_REQUIRED
    elif PROGRESSION in statuses:
        disposition = REVIEW_REQUIRED
    else:
        disposition = RECONCILED

    sources = []
    for index, (bundle, verification) in enumerate(zip(bundles, verifications)):
        audit = bundle["audit"]
        sources.append({
            "index": index,
            "bundle_digest": bundle["bundle_digest"],
            "repository_instance_id": bundle["repository_instance_id"],
            "local_status": audit["local_status"],
            "backup_status": audit["backup_status"],
            "audit_disposition": audit["disposition"],
            "verification_report_digest": verification["report_digest"],
        })

    body = {
        "format": RECONCILIATION_FORMAT,
        "schema_version": RECONCILIATION_SCHEMA_VERSION,
        "disposition": disposition,
        "repository_instance_ids": repository_ids,
        "source_count": len(sources),
        "sources": sources,
        "pairwise_comparison_count": len(pairwise),
        "pairwise_comparisons": pairwise,
        "source_selection": "NOT_PERFORMED",
        "backup_preference": "NOT_INFERRED",
        "external_reference_authenticated": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "recommendation": {
            RECONCILED: "Evidence is internally reconcilable; independently authenticate retained references before any separately authorized action.",
            REVIEW_REQUIRED: "Evidence histories differ by progression or regression; review provenance and retained references before deciding anything.",
            QUARANTINE_REQUIRED: "Conflicting or divergent evidence requires quarantine from automated recovery decisions and forensic review.",
            INCOMPARABLE: "Evidence spans different repository scopes; do not combine these histories.",
        }[disposition],
        "limitations": [
            "only the supplied canonical decision bundles are considered",
            "bundle and report digests are unkeyed and do not authenticate authorship or trusted time",
            "external reference assertions are compared but not authenticated or freshness-checked",
            "backup provenance and custody are not established",
            "the reconciler does not select a preferred source, mutate stores, restore data, authorize, or execute recovery",
        ],
    }
    return {**body, "reconciliation_digest": _digest(body)}


def verify_inventory_recovery_evidence_reconciliation(
    bundle_payloads,
    report: dict,
) -> bool:
    if not isinstance(report, dict) or "reconciliation_digest" not in report:
        return False
    try:
        return report == reconcile_inventory_recovery_evidence(bundle_payloads)
    except (TypeError, ValueError):
        return False
