"""Portable, offline-verifiable history of decision reconciliation lifecycle audits."""
from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit import (
    verify_governance_decision_reconciliation_lifecycle_audit,
    GovernanceDecisionReconciliationLifecycleAuditError,
)

HISTORY_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history"
HISTORY_SCHEMA_VERSION = "0.1"
MAX_HISTORY_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 256


class GovernanceDecisionReconciliationLifecycleAuditHistoryError(ValueError):
    """Portable decision reconciliation audit history is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _valid_time(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "duplicate JSON key"
            )
        result[key] = value
    return result


def _reject_constant(_value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
        "non-finite JSON value"
    )


def build_governance_decision_reconciliation_lifecycle_audit_history(
    audit_payloads: list[bytes], *, stream_id: str, created_at: list[str]
) -> bytes:
    """Build an ordered history from exact, independently replay-verified audit reports."""
    if not isinstance(stream_id, str) or not stream_id.strip() or len(stream_id) > 160:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryError("invalid stream_id")
    if (not isinstance(audit_payloads, list) or not audit_payloads
            or len(audit_payloads) > MAX_ENTRIES
            or not isinstance(created_at, list) or len(created_at) != len(audit_payloads)):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
            "invalid audit history entry count"
        )
    encoded_payload_bytes = 0
    for audit_payload in audit_payloads:
        if not isinstance(audit_payload, bytes) or not audit_payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "audit payloads must be non-empty bytes"
            )
        encoded_payload_bytes += 4 * ((len(audit_payload) + 2) // 3)
        if encoded_payload_bytes > MAX_HISTORY_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "history encoded audit payloads exceed size limit"
            )

    entries = []
    previous = None
    for generation, (audit_payload, timestamp) in enumerate(
        zip(audit_payloads, created_at), 1
    ):
        if not _valid_time(timestamp):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "created_at must be timezone-aware ISO-8601"
            )
        verified = verify_governance_decision_reconciliation_lifecycle_audit(
            audit_payload
        )
        body = {
            "stream_id": stream_id.strip(),
            "generation": generation,
            "previous_event_digest": previous,
            "created_at": timestamp,
            "audit_digest": verified["audit_digest"],
            "audit_payload_b64": base64.b64encode(audit_payload).decode("ascii"),
        }
        event = {**body, "event_digest": _digest(body)}
        entries.append(event)
        previous = event["event_digest"]
    body = {
        "format": HISTORY_FORMAT,
        "schema_version": HISTORY_SCHEMA_VERSION,
        "stream_id": stream_id.strip(),
        "entries": entries,
        "head_digest": previous,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "limitations": [
            "history contains only the exact audit reports supplied by the caller",
            "stream identity and timestamps are caller supplied, not authenticated",
            "unkeyed digests do not establish authorship, external custody, or anti-rollback",
            "a longer history is not necessarily authoritative or complete",
            "the history does not select a device, merge evidence, or authorize recovery",
        ],
    }
    payload = canonical_json({**body, "history_digest": _digest(body)}).encode("utf-8")
    if len(payload) > MAX_HISTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
            "history exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history(
    payload: bytes,
) -> dict:
    """Replay every embedded audit report and verify the portable event chain."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_HISTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
            "payload must be non-empty bytes within size limit"
        )
    try:
        history = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "stream_id", "entries", "head_digest",
            "external_custody_authenticated", "trusted_time_established",
            "history_completeness_established", "limitations", "history_digest",
        }
        if not isinstance(history, dict) or set(history) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "history schema mismatch"
            )
        entries = history["entries"]
        if (history["format"] != HISTORY_FORMAT
                or history["schema_version"] != HISTORY_SCHEMA_VERSION
                or not isinstance(history["stream_id"], str)
                or not history["stream_id"].strip()
                or len(history["stream_id"]) > 160
                or not isinstance(entries, list) or not entries
                or len(entries) > MAX_ENTRIES
                or history["external_custody_authenticated"] is not False
                or history["trusted_time_established"] is not False
                or history["history_completeness_established"] is not False):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "history metadata or assertions invalid"
            )
        previous = None
        verified_entries = []
        for generation, event in enumerate(entries, 1):
            if not isinstance(event, dict) or set(event) != {
                "stream_id", "generation", "previous_event_digest", "created_at",
                "audit_digest", "audit_payload_b64", "event_digest",
            }:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                    "event schema mismatch"
                )
            if (event["stream_id"] != history["stream_id"]
                    or type(event["generation"]) is not int
                    or event["generation"] != generation
                    or event["previous_event_digest"] != previous
                    or not _valid_time(event["created_at"])
                    or not isinstance(event["audit_payload_b64"], str)):
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                    "event sequence or linkage invalid"
                )
            event_body = {key: value for key, value in event.items()
                          if key != "event_digest"}
            if event["event_digest"] != _digest(event_body):
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                    "event digest mismatch"
                )
            raw = base64.b64decode(event["audit_payload_b64"], validate=True)
            audit = verify_governance_decision_reconciliation_lifecycle_audit(raw)
            if audit["audit_digest"] != event["audit_digest"]:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                    "embedded audit digest binding mismatch"
                )
            verified_entries.append({
                "generation": generation,
                "created_at": event["created_at"],
                "audit_digest": audit["audit_digest"],
                "event_digest": event["event_digest"],
                "disposition": audit["disposition"],
                "bundle_count": audit["bundle_count"],
                "comparison_count": audit["comparison_count"],
            })
            previous = event["event_digest"]
        limitations = [
            "history contains only the exact audit reports supplied by the caller",
            "stream identity and timestamps are caller supplied, not authenticated",
            "unkeyed digests do not establish authorship, external custody, or anti-rollback",
            "a longer history is not necessarily authoritative or complete",
            "the history does not select a device, merge evidence, or authorize recovery",
        ]
        body = {
            "format": HISTORY_FORMAT,
            "schema_version": HISTORY_SCHEMA_VERSION,
            "stream_id": history["stream_id"],
            "entries": entries,
            "head_digest": previous,
            "external_custody_authenticated": False,
            "trusted_time_established": False,
            "history_completeness_established": False,
            "limitations": limitations,
        }
        if (history["head_digest"] != previous
                or history["limitations"] != limitations
                or history["history_digest"] != _digest(body)
                or canonical_json(history).encode("utf-8") != payload):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "history head, digest, projection, or canonical form invalid"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError,
            ValueError, binascii.Error,
            GovernanceDecisionReconciliationLifecycleAuditError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryError(
            "invalid decision reconciliation audit history"
        ) from exc
    return {
        "verified": True,
        "stream_id": history["stream_id"],
        "entry_count": len(verified_entries),
        "entries": verified_entries,
        "history_head": previous,
        "history_digest": history["history_digest"],
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "limitations": limitations,
    }
