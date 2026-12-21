"""Portable, deterministic governance trust verification reports (offline V0.1).

Reports bind the original history bundle and supplied checkpoint/anchor inputs.
Their outer digest is unkeyed: it detects accidental edits, not hostile
replacement of the complete report or its caller-supplied trust context.
"""
from __future__ import annotations

import base64
import hashlib
import json

from jarvis_core.checkpoint_anchor import CheckpointAnchor
from jarvis_core.governance_anchor_audit import audit_governance_checkpoint_against_anchor
from jarvis_core.governance_trust_verifier import verify_governance_trust_evidence
from jarvis_core.provenance import canonical_json

REPORT_FORMAT = "jarvis-governance-trust-verification-report"
REPORT_SCHEMA_VERSION = "0.1"
MAX_REPORT_BYTES = 8 * 1024 * 1024


class GovernanceTrustReportError(ValueError):
    """Portable governance trust report is invalid."""


def _anchor_projection(anchor):
    if anchor is None:
        return None
    if not isinstance(anchor, CheckpointAnchor):
        raise GovernanceTrustReportError("anchor must be a CheckpointAnchor or None")
    return {
        "key_id": anchor.key_id,
        "public_key_b64": anchor.public_key_b64,
        "checkpoint_digest": anchor.checkpoint_digest,
        "generation": anchor.generation,
    }


def _reject_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceTrustReportError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceTrustReportError("non-finite JSON number")


def _digest(body):
    return "sha256:" + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def build_governance_trust_report(
    history_bundle_payload: bytes,
    *,
    signed_checkpoint: dict | None = None,
    anchor: CheckpointAnchor | None = None,
    peer_anchor: CheckpointAnchor | None = None,
    expected_scope_id: str,
    comparison_history_bundle_payload: bytes | None = None,
) -> bytes:
    """Build a canonical report by replaying supplied history/checkpoint/anchor evidence."""
    if not isinstance(history_bundle_payload, bytes) or not history_bundle_payload:
        raise GovernanceTrustReportError("history bundle must be non-empty bytes")
    if signed_checkpoint is not None and anchor is None:
        raise GovernanceTrustReportError("signed checkpoint audit requires an anchor snapshot")
    trust = verify_governance_trust_evidence(
        history_bundle_payload,
        signed_checkpoint=signed_checkpoint,
        trusted_public_key_b64=None if anchor is None else anchor.public_key_b64,
        expected_key_id=None if anchor is None else anchor.key_id,
        expected_scope_id=expected_scope_id if signed_checkpoint is not None else None,
        expected_previous_checkpoint_digest=None if anchor is None else anchor.checkpoint_digest,
        comparison_history_bundle_payload=comparison_history_bundle_payload,
    )
    anchor_audit = None
    if signed_checkpoint is not None:
        anchor_audit = audit_governance_checkpoint_against_anchor(
            signed_checkpoint, anchor, expected_scope_id=expected_scope_id,
            history_bundle_payload=history_bundle_payload, peer_anchor=peer_anchor,
        )
    body = {
        "format": REPORT_FORMAT,
        "schema_version": REPORT_SCHEMA_VERSION,
        "history_bundle_b64": base64.b64encode(history_bundle_payload).decode("ascii"),
        "comparison_history_bundle_b64": (
            None if comparison_history_bundle_payload is None
            else base64.b64encode(comparison_history_bundle_payload).decode("ascii")
        ),
        "signed_checkpoint": signed_checkpoint,
        "anchor": _anchor_projection(anchor),
        "peer_anchor": _anchor_projection(peer_anchor),
        "expected_scope_id": expected_scope_id,
        "trust_verification": trust,
        "anchor_audit": anchor_audit,
        "limitations": [
            "report digest is unkeyed and does not authenticate report authorship or custody",
            "caller-supplied anchor and peer snapshots are not authenticated or freshness-checked",
            "trusted time and complete history are not established",
            "report does not select a source, advance an anchor, authorize recovery, or execute actions",
        ],
    }
    report = {**body, "report_digest": _digest(body)}
    payload = canonical_json(report).encode("utf-8")
    if len(payload) > MAX_REPORT_BYTES:
        raise GovernanceTrustReportError("report exceeds size limit")
    return payload


def verify_governance_trust_report(payload: bytes) -> dict:
    """Strictly import and rebuild a report from its embedded original inputs."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_REPORT_BYTES:
        raise GovernanceTrustReportError("report must be non-empty bytes within size limit")
    try:
        report = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GovernanceTrustReportError("invalid report JSON") from exc
    required = {
        "format", "schema_version", "history_bundle_b64",
        "comparison_history_bundle_b64", "signed_checkpoint", "anchor",
        "peer_anchor", "expected_scope_id", "trust_verification",
        "anchor_audit", "limitations", "report_digest",
    }
    if not isinstance(report, dict) or set(report) != required:
        raise GovernanceTrustReportError("report schema mismatch")
    body = {key: value for key, value in report.items() if key != "report_digest"}
    if (
        report["format"] != REPORT_FORMAT
        or report["schema_version"] != REPORT_SCHEMA_VERSION
        or report["report_digest"] != _digest(body)
        or canonical_json(report).encode("utf-8") != payload
    ):
        raise GovernanceTrustReportError("report digest, version, or canonical encoding invalid")
    try:
        history = base64.b64decode(report["history_bundle_b64"], validate=True)
        comparison = (
            None if report["comparison_history_bundle_b64"] is None
            else base64.b64decode(report["comparison_history_bundle_b64"], validate=True)
        )
        anchor_data = report["anchor"]
        peer_data = report["peer_anchor"]
        anchor = None if anchor_data is None else CheckpointAnchor(**anchor_data)
        peer = None if peer_data is None else CheckpointAnchor(**peer_data)
    except (TypeError, ValueError) as exc:
        raise GovernanceTrustReportError("embedded report inputs are malformed") from exc
    rebuilt = build_governance_trust_report(
        history,
        signed_checkpoint=report["signed_checkpoint"],
        anchor=anchor,
        peer_anchor=peer,
        expected_scope_id=report["expected_scope_id"],
        comparison_history_bundle_payload=comparison,
    )
    if rebuilt != payload:
        raise GovernanceTrustReportError("report does not match replayed evidence")
    return {
        "format": "jarvis-governance-trust-report-verification",
        "schema_version": "0.1",
        "verified": True,
        "report_digest": report["report_digest"],
        "trust_disposition": report["trust_verification"]["disposition"],
        "anchor_disposition": (
            None if report["anchor_audit"] is None
            else report["anchor_audit"]["disposition"]
        ),
        "external_anchor_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "source_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": report["limitations"],
    }
