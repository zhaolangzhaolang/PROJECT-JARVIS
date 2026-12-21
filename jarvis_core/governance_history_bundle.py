"""Portable offline verification for SQLite governance history snapshots.

This verifies supplied history and replays each report against supplied source
decision-bundle bytes. It does not authenticate custody, freshness, or an
external checkpoint and cannot prove that the supplied history is complete.
"""
from __future__ import annotations

import base64
import binascii
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_inventory_governance import (
    verify_inventory_recovery_evidence_governance,
)
from jarvis_core.sqlite_recovery_evidence_governance import (
    EVENT_FORMAT, STORE_SCHEMA_VERSION,
)

HISTORY_BUNDLE_FORMAT = "jarvis-inventory-evidence-governance-history"
HISTORY_BUNDLE_SCHEMA_VERSION = "0.1"
MAX_HISTORY_BUNDLE_BYTES = 4 * 1024 * 1024


class GovernanceHistoryVerificationError(ValueError):
    """Portable governance history is malformed or fails offline replay."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceHistoryVerificationError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceHistoryVerificationError("non-finite JSON number")


def build_governance_history_bundle(history, source_payloads_by_generation) -> bytes:
    """Build a canonical portable bundle with original source bytes per event."""
    if not isinstance(history, (list, tuple)) or not history:
        raise GovernanceHistoryVerificationError("non-empty history is required")
    if not isinstance(source_payloads_by_generation, dict):
        raise GovernanceHistoryVerificationError("source payload map must be an object")
    entries = []
    for index, item in enumerate(history, 1):
        if not isinstance(item, dict) or set(item) != {"event", "report"}:
            raise GovernanceHistoryVerificationError("history entry schema mismatch")
        payloads = source_payloads_by_generation.get(index)
        if not isinstance(payloads, (list, tuple)) or not payloads:
            raise GovernanceHistoryVerificationError("source payloads missing for generation")
        if not all(isinstance(payload, bytes) and payload for payload in payloads):
            raise GovernanceHistoryVerificationError("source payloads must be non-empty bytes")
        entries.append({
            "event": item["event"],
            "report": item["report"],
            "source_bundle_payloads_b64": [
                base64.b64encode(payload).decode("ascii") for payload in payloads
            ],
        })
    if set(source_payloads_by_generation) != set(range(1, len(entries) + 1)):
        raise GovernanceHistoryVerificationError("source payload map has unknown generations")
    body = {
        "format": HISTORY_BUNDLE_FORMAT,
        "schema_version": HISTORY_BUNDLE_SCHEMA_VERSION,
        "entries": entries,
    }
    payload = canonical_json({**body, "bundle_digest": _digest(body)}).encode("utf-8")
    if len(payload) > MAX_HISTORY_BUNDLE_BYTES:
        raise GovernanceHistoryVerificationError("history bundle exceeds size limit")
    return payload


def verify_governance_history_bundle(payload: bytes) -> dict:
    """Strictly import, verify the event chain, and replay every report."""
    if not isinstance(payload, bytes) or not payload:
        raise GovernanceHistoryVerificationError("payload must be non-empty bytes")
    if len(payload) > MAX_HISTORY_BUNDLE_BYTES:
        raise GovernanceHistoryVerificationError("history bundle exceeds size limit")
    try:
        decoded = payload.decode("utf-8", errors="strict")
        bundle = json.loads(
            decoded, object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, binascii.Error) as exc:
        raise GovernanceHistoryVerificationError("invalid UTF-8 JSON bundle") from exc
    if not isinstance(bundle, dict) or set(bundle) != {
        "format", "schema_version", "entries", "bundle_digest",
    }:
        raise GovernanceHistoryVerificationError("bundle schema mismatch")
    body = {key: value for key, value in bundle.items() if key != "bundle_digest"}
    if (
        bundle["format"] != HISTORY_BUNDLE_FORMAT
        or bundle["schema_version"] != HISTORY_BUNDLE_SCHEMA_VERSION
        or bundle["bundle_digest"] != _digest(body)
        or canonical_json(bundle).encode("utf-8") != payload
        or not isinstance(bundle["entries"], list)
        or not bundle["entries"]
    ):
        raise GovernanceHistoryVerificationError("bundle format, digest, or canonical form invalid")

    previous_by_stream = {}
    verified = []
    for generation, entry in enumerate(bundle["entries"], 1):
        if not isinstance(entry, dict) or set(entry) != {
            "event", "report", "source_bundle_payloads_b64",
        }:
            raise GovernanceHistoryVerificationError("entry schema mismatch")
        event, report, encoded_sources = (
            entry["event"], entry["report"], entry["source_bundle_payloads_b64"]
        )
        if not isinstance(event, dict) or set(event) != {
            "format", "schema_version", "stream_id", "generation",
            "previous_event_digest", "governance_digest", "overall_state",
            "created_at", "event_digest",
        }:
            raise GovernanceHistoryVerificationError("event schema mismatch")
        stream_id = event["stream_id"]
        if not isinstance(stream_id, str) or not stream_id.strip():
            raise GovernanceHistoryVerificationError("invalid stream id")
        expected_generation, previous = previous_by_stream.get(stream_id, (1, None))
        if (
            event["format"] != EVENT_FORMAT
            or event["schema_version"] != STORE_SCHEMA_VERSION
            or type(event["generation"]) is not int
            or event["generation"] != expected_generation
            or event["previous_event_digest"] != previous
            or not isinstance(event["created_at"], str)
        ):
            raise GovernanceHistoryVerificationError("event sequence or linkage invalid")
        event_body = {key: value for key, value in event.items() if key != "event_digest"}
        if event["event_digest"] != _digest(event_body):
            raise GovernanceHistoryVerificationError("event digest mismatch")
        if (
            not isinstance(report, dict)
            or event["governance_digest"] != report.get("governance_digest")
            or event["overall_state"] != report.get("overall_state")
        ):
            raise GovernanceHistoryVerificationError("event/report binding mismatch")
        if not isinstance(encoded_sources, list) or not encoded_sources:
            raise GovernanceHistoryVerificationError("source payload list missing")
        try:
            source_payloads = [
                base64.b64decode(value, validate=True) for value in encoded_sources
            ]
        except (TypeError, ValueError, binascii.Error) as exc:
            raise GovernanceHistoryVerificationError("invalid source payload encoding") from exc
        if any(not value for value in source_payloads):
            raise GovernanceHistoryVerificationError("empty source payload")
        if not verify_inventory_recovery_evidence_governance(source_payloads, report):
            raise GovernanceHistoryVerificationError("governance report replay mismatch")
        previous_by_stream[stream_id] = (
            expected_generation + 1, event["event_digest"]
        )
        verified.append({
            "stream_id": stream_id,
            "generation": event["generation"],
            "event_digest": event["event_digest"],
            "governance_digest": report["governance_digest"],
            "source_count": len(source_payloads),
            "source_payload_digests": [
                "sha256:" + sha256_digest(source_payload) for source_payload in source_payloads
            ],
        })
    return {
        "format": "jarvis-inventory-evidence-governance-history-verification",
        "schema_version": "0.1",
        "entry_count": len(verified),
        "verified_entries": verified,
        "event_chains_verified": True,
        "source_report_replay_verified": True,
        "external_custody_authenticated": False,
        "freshness_established": False,
        "history_completeness_established": False,
        "limitations": [
            "verification covers only entries and source bytes included in this bundle",
            "unkeyed digests do not authenticate authorship, trusted time, or custody",
            "an attacker able to replace the complete bundle can recompute its unkeyed digests",
            "no external anchor, provider, database, restore, authorization, or execution is used",
        ],
    }
