"""Portable history of human decisions over decision-reconciliation audit histories."""
from __future__ import annotations

import base64
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision,
)

HISTORY_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-decision-history"
HISTORY_SCHEMA_VERSION = "0.1"
MAX_HISTORY_BYTES = 96 * 1024 * 1024
MAX_ENTRIES = 10000


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(ValueError):
    """Portable audit-history decision history is invalid."""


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
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "duplicate JSON key"
            )
        result[key] = value
    return result


def _reject_constant(_value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
        "non-finite JSON value"
    )


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
    decision_payloads: list[bytes], *, stream_id: str, created_at: list[str]
) -> bytes:
    """Build a portable, hash-linked sequence from exact verified decision records."""
    if not isinstance(stream_id, str) or not stream_id.strip() or len(stream_id) > 160:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
            "invalid stream_id"
        )
    if (not isinstance(decision_payloads, list) or not decision_payloads
            or len(decision_payloads) > MAX_ENTRIES):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
            "decision payload inventory is empty or too large"
        )
    if (not isinstance(created_at, list) or len(created_at) != len(decision_payloads)
            or any(not _valid_time(item) for item in created_at)):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
            "created_at must provide a timezone-aware timestamp for every entry"
        )
    entries = []
    previous = None
    for generation, (payload, timestamp) in enumerate(zip(decision_payloads, created_at), 1):
        if not isinstance(payload, bytes) or not payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "decision payload must be non-empty bytes"
            )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision(
            payload
        )
        body = {
            "generation": generation,
            "created_at": timestamp,
            "decision_record_digest": verified["decision_record_digest"],
            "decision_payload_b64": base64.b64encode(payload).decode("ascii"),
            "previous_event_digest": previous,
        }
        event_digest = _digest(body)
        entries.append({**body, "event_digest": event_digest})
        previous = event_digest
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
            "stream identity and timestamps are caller supplied",
            "decision records contain unauthenticated reviewer labels and authority claims",
            "unkeyed digests do not authenticate authorship or external custody",
            "the bundle proves only the exact ordered entries supplied",
            "a longer history is not necessarily authoritative or complete",
        ],
    }
    result = {**body, "history_digest": _digest(body)}
    payload = canonical_json(result).encode("utf-8")
    if len(payload) > MAX_HISTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
            "history exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
    payload: bytes,
) -> dict:
    """Replay every decision record and verify the complete portable generation chain."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_HISTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
            "history payload size/type invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject_constant
        )
        required = {
            "format", "schema_version", "stream_id", "entries", "head_digest",
            "external_custody_authenticated", "trusted_time_established",
            "history_completeness_established", "limitations", "history_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "history schema mismatch"
            )
        if value["format"] != HISTORY_FORMAT or value["schema_version"] != HISTORY_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "unsupported history format"
            )
        if (not isinstance(value["stream_id"], str) or not value["stream_id"].strip()
                or len(value["stream_id"]) > 160):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "invalid stream identity"
            )
        entries = value["entries"]
        if not isinstance(entries, list) or not entries or len(entries) > MAX_ENTRIES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "invalid history entries"
            )
        previous = None
        decisions = []
        for generation, entry in enumerate(entries, 1):
            if not isinstance(entry, dict) or set(entry) != {
                "generation", "created_at", "decision_record_digest",
                "decision_payload_b64", "previous_event_digest", "event_digest",
            }:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                    "event schema mismatch"
                )
            if type(entry["generation"]) is not int or entry["generation"] != generation:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                    "generation sequence mismatch"
                )
            if not _valid_time(entry["created_at"]):
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                    "invalid event timestamp"
                )
            if entry["previous_event_digest"] != previous:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                    "event chain linkage mismatch"
                )
            if not isinstance(entry["decision_payload_b64"], str):
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                    "invalid decision payload encoding"
                )
            decision_payload = base64.b64decode(entry["decision_payload_b64"], validate=True)
            verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision(
                decision_payload
            )
            if verified["decision_record_digest"] != entry["decision_record_digest"]:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                    "decision record binding mismatch"
                )
            body = {key: item for key, item in entry.items() if key != "event_digest"}
            expected = _digest(body)
            if entry["event_digest"] != expected:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                    "event digest mismatch"
                )
            previous = expected
            decisions.append(verified["decision"])
        limitations = [
            "stream identity and timestamps are caller supplied",
            "decision records contain unauthenticated reviewer labels and authority claims",
            "unkeyed digests do not authenticate authorship or external custody",
            "the bundle proves only the exact ordered entries supplied",
            "a longer history is not necessarily authoritative or complete",
        ]
        body = {key: item for key, item in value.items() if key != "history_digest"}
        expected_body = {
            "format": HISTORY_FORMAT,
            "schema_version": HISTORY_SCHEMA_VERSION,
            "stream_id": value["stream_id"].strip(),
            "entries": entries,
            "head_digest": previous,
            "external_custody_authenticated": False,
            "trusted_time_established": False,
            "history_completeness_established": False,
            "limitations": limitations,
        }
        if (value["head_digest"] != previous or body != expected_body
                or value["history_digest"] != _digest(body)):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "history head, digest, or projection mismatch"
            )
        if canonical_json(value).encode("utf-8") != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
                "history is not canonical JSON"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError(
            "invalid audit-history decision history"
        ) from exc
    return {
        "verified": True,
        "stream_id": value["stream_id"],
        "entry_count": len(entries),
        "head_digest": value["head_digest"],
        "history_digest": value["history_digest"],
        "decisions": decisions,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
    }
