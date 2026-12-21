"""Deterministic, read-only governance policy decisions over verified reports.

Policy outcomes route evidence for human review or quarantine. They never
authorize recovery, select a source, advance an anchor, or execute actions.
"""
from __future__ import annotations

import base64
import hashlib
import json

from jarvis_core.governance_trust_report import verify_governance_trust_report
from jarvis_core.provenance import canonical_json

POLICY_FORMAT = "jarvis-governance-trust-policy-decision"
POLICY_SCHEMA_VERSION = "0.1"
MAX_POLICY_BYTES = 10 *  1024 * 1024

MANUAL_REVIEW = "MANUAL_REVIEW_REQUIRED"
QUARANTINE = "QUARANTINE_REQUIRED"
INSUFFICIENT = "INSUFFICIENT_TRUST"
INVALID = "INVALID_EVIDENCE"


class GovernanceTrustPolicyError(ValueError):
    """Governance policy input or decision bundle is invalid."""


def _digest(body: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _reject_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceTrustPolicyError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceTrustPolicyError("non-finite JSON number")


def _decide(verification: dict) -> dict:
    trust = verification["trust_disposition"]
    anchor = verification["anchor_disposition"]
    if trust == "HISTORY_DIVERGENCE" or anchor == "ANCHOR_MISMATCH":
        disposition = QUARANTINE
        reason = "supplied histories or anchor snapshots conflict"
    elif trust == "INSUFFICIENT_TRUST" or anchor == "INSUFFICIENT_ANCHOR":
        disposition = INSUFFICIENT
        reason = "required independently supplied trust evidence is absent"
    elif trust == "TRUSTED_RELATIVE_TO_SUPPLIED_PIN" and anchor == "CONSISTENT_WITH_SUPPLIED_ANCHOR":
        disposition = MANUAL_REVIEW
        reason = "evidence is internally consistent relative to supplied trust inputs"
    else:
        disposition = QUARANTINE
        reason = "verification state is unrecognized or internally inconsistent"
    return {
        "disposition": disposition,
        "reason_code": reason,
        "manual_review_required": disposition == MANUAL_REVIEW,
        "quarantine_required": disposition == QUARANTINE,
        "additional_trust_evidence_required": disposition == INSUFFICIENT,
        "source_selected": False,
        "anchor_advanced": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }


def build_governance_trust_policy_decision(report_payload: bytes) -> bytes:
    """Verify a portable trust report and produce a deterministic policy decision."""
    if not isinstance(report_payload, bytes) or not report_payload:
        raise GovernanceTrustPolicyError("report payload must be non-empty bytes")
    try:
        verification = verify_governance_trust_report(report_payload)
    except (TypeError, ValueError) as exc:
        raise GovernanceTrustPolicyError("trust report failed verification") from exc
    body = {
        "format": POLICY_FORMAT,
        "schema_version": POLICY_SCHEMA_VERSION,
        "report_b64": base64.b64encode(report_payload).decode("ascii"),
        "report_digest": verification["report_digest"],
        "verification": verification,
        "decision": _decide(verification),
        "policy_version": "governance-trust-policy-v0.1",
        "limitations": [
            "policy is deterministic routing guidance, not an authorization decision",
            "caller-supplied anchor provenance and freshness remain unauthenticated",
            "manual review does not imply approval or permission to restore data",
            "no source is selected, no anchor is advanced, and no action is executed",
        ],
    }
    result = {**body, "decision_digest": _digest(body)}
    payload = canonical_json(result).encode("utf-8")
    if len(payload) > MAX_POLICY_BYTES:
        raise GovernanceTrustPolicyError("policy decision exceeds size limit")
    return payload


def verify_governance_trust_policy_decision(payload: bytes) -> dict:
    """Strictly replay the embedded trust report and rebuild the policy decision."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_POLICY_BYTES:
        raise GovernanceTrustPolicyError("policy payload must be non-empty bytes within size limit")
    try:
        decision = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GovernanceTrustPolicyError("invalid policy decision JSON") from exc
    required = {
        "format", "schema_version", "report_b64", "report_digest",
        "verification", "decision", "policy_version", "limitations",
        "decision_digest",
    }
    if not isinstance(decision, dict) or set(decision) != required:
        raise GovernanceTrustPolicyError("policy decision schema mismatch")
    body = {key: value for key, value in decision.items() if key != "decision_digest"}
    if (
        decision["format"] != POLICY_FORMAT
        or decision["schema_version"] != POLICY_SCHEMA_VERSION
        or decision["policy_version"] != "governance-trust-policy-v0.1"
        or decision["decision_digest"] != _digest(body)
        or canonical_json(decision).encode("utf-8") != payload
    ):
        raise GovernanceTrustPolicyError("policy digest, version, or canonical encoding invalid")
    try:
        report_payload = base64.b64decode(decision["report_b64"], validate=True)
        rebuilt = build_governance_trust_policy_decision(report_payload)
    except (TypeError, ValueError) as exc:
        raise GovernanceTrustPolicyError("embedded report failed replay") from exc
    if rebuilt != payload:
        raise GovernanceTrustPolicyError("policy decision does not match replayed report")
    return {
        "format": "jarvis-governance-trust-policy-verification",
        "schema_version": "0.1",
        "verified": True,
        "decision_digest": decision["decision_digest"],
        "disposition": decision["decision"]["disposition"],
        "manual_review_required": decision["decision"]["manual_review_required"],
        "quarantine_required": decision["decision"]["quarantine_required"],
        "additional_trust_evidence_required": decision["decision"]["additional_trust_evidence_required"],
        "source_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": decision["limitations"],
    }
