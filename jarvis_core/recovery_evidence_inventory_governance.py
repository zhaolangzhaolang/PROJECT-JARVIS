"""Read-only governance classification for inventory recovery evidence."""
from __future__ import annotations

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    import_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_reconciliation import (
    reconcile_inventory_recovery_evidence,
)

GOVERNANCE_FORMAT = "jarvis-recovery-evidence-inventory-governance"
GOVERNANCE_SCHEMA_VERSION = "0.1"

ACCEPTED_FOR_REVIEW = "ACCEPTED_FOR_REVIEW"
REVIEW_REQUIRED = "REVIEW_REQUIRED"
QUARANTINED = "QUARANTINED"
INSUFFICIENT_TRUST = "INSUFFICIENT_TRUST"
INCOMPARABLE = "INCOMPARABLE"


class InventoryEvidenceGovernanceError(ValueError):
    """Evidence set cannot be classified by the governance layer."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _classify_source(index: int, bundle: dict) -> dict:
    audit = bundle["audit"]
    local = audit["local_status"]
    backup = audit["backup_status"]
    if local in ("INVALID_LOCAL_HISTORY", "SCOPE_MISMATCH", "FORK_OR_REWRITE"):
        state = QUARANTINED
        reason = "local history is invalid, out of scope, or conflicts with the retained assertion"
    elif local == "REFERENCE_UNAVAILABLE":
        state = INSUFFICIENT_TRUST
        reason = "no usable retained reference is included; freshness cannot be established"
    elif local in ("LOCAL_BEHIND_EXPECTED", "LOCAL_AHEAD_EXPECTED"):
        state = REVIEW_REQUIRED
        reason = "local lifecycle head differs in generation from the supplied retained assertion"
    elif local != "HEALTHY":
        state = REVIEW_REQUIRED
        reason = "local audit disposition requires explicit review"
    else:
        state = ACCEPTED_FOR_REVIEW
        reason = "local history matches the caller-supplied assertion; assertion authenticity remains unverified"

    backup_state = "NOT_SUPPLIED"
    if backup is not None:
        if backup in ("INVALID_BACKUP_HISTORY", "SCOPE_MISMATCH", "BACKUP_FORK_OR_REWRITE"):
            backup_state = QUARANTINED
        elif backup in ("REFERENCE_UNAVAILABLE",):
            backup_state = INSUFFICIENT_TRUST
        elif backup in ("BACKUP_BEHIND_EXPECTED", "BACKUP_AHEAD_EXPECTED"):
            backup_state = REVIEW_REQUIRED
        elif backup == "HEALTHY":
            backup_state = ACCEPTED_FOR_REVIEW
        else:
            backup_state = REVIEW_REQUIRED

    return {
        "index": index,
        "bundle_digest": bundle["bundle_digest"],
        "repository_instance_id": bundle["repository_instance_id"],
        "governance_state": state,
        "reason": reason,
        "local_status": local,
        "backup_status": backup,
        "backup_governance_state": backup_state,
        "retention_reference_authenticated": False,
        "freshness_established": False,
        "supersedes": [],
        "superseded_by": [],
    }


def govern_inventory_recovery_evidence(bundle_payloads) -> dict:
    """Classify each supplied bundle; no implicit acceptance, retention, or deletion."""
    try:
        if not isinstance(bundle_payloads, (list, tuple)) or not bundle_payloads:
            raise InventoryEvidenceGovernanceError("at least one decision bundle is required")
        bundles = [
            import_inventory_recovery_decision_bundle(payload)
            for payload in bundle_payloads
        ]
        reconciliation = (
            reconcile_inventory_recovery_evidence(bundle_payloads)
            if len(bundle_payloads) >= 2 else None
        )
    except (TypeError, ValueError) as exc:
        if isinstance(exc, InventoryEvidenceGovernanceError):
            raise
        raise InventoryEvidenceGovernanceError(
            "one or more decision bundles failed strict import or replay"
        ) from exc

    sources = [
        _classify_source(index, bundle)
        for index, bundle in enumerate(bundles)
    ]
    states = [source["governance_state"] for source in sources]
    if QUARANTINED in states:
        overall = QUARANTINED
    elif INSUFFICIENT_TRUST in states:
        overall = INSUFFICIENT_TRUST
    elif REVIEW_REQUIRED in states:
        overall = REVIEW_REQUIRED
    elif reconciliation is not None and reconciliation["disposition"] == "INCOMPARABLE":
        overall = INCOMPARABLE
    elif reconciliation is not None and reconciliation["disposition"] in (
        "QUARANTINE_REQUIRED", "REVIEW_REQUIRED",
    ):
        overall = REVIEW_REQUIRED
    else:
        overall = ACCEPTED_FOR_REVIEW

    body = {
        "format": GOVERNANCE_FORMAT,
        "schema_version": GOVERNANCE_SCHEMA_VERSION,
        "overall_state": overall,
        "source_count": len(sources),
        "sources": sources,
        "reconciliation_digest": (
            None if reconciliation is None
            else reconciliation["reconciliation_digest"]
        ),
        "policy_actions": {
            "accept_for_human_review": [
                source["index"] for source in sources
                if source["governance_state"] == ACCEPTED_FOR_REVIEW
            ],
            "require_review": [
                source["index"] for source in sources
                if source["governance_state"] == REVIEW_REQUIRED
            ],
            "quarantine": [
                source["index"] for source in sources
                if source["governance_state"] == QUARANTINED
            ],
            "insufficient_trust": [
                source["index"] for source in sources
                if source["governance_state"] == INSUFFICIENT_TRUST
            ],
        },
        "retention_policy": "NO_AUTOMATIC_RETENTION_OR_DELETION",
        "supersession_policy": "NO_AUTOMATIC_SUPERSESSION",
        "external_reference_authenticated": False,
        "freshness_established": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "governance states are diagnostic classifications, not cryptographic trust decisions",
            "caller-supplied external references are not authenticated or freshness-checked",
            "the supplied bundle set may be incomplete; absent evidence cannot be inferred",
            "unkeyed digests do not prove authorship, trusted time, or anti-rollback",
            "no evidence is automatically deleted, superseded, promoted to trusted, restored, or executed",
        ],
    }
    return {**body, "governance_digest": _digest(body)}


def verify_inventory_recovery_evidence_governance(bundle_payloads, report: dict) -> bool:
    if not isinstance(report, dict) or "governance_digest" not in report:
        return False
    try:
        return report == govern_inventory_recovery_evidence(bundle_payloads)
    except (TypeError, ValueError):
        return False
