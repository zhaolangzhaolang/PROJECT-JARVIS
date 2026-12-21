"""Portable, versioned history of governance policy lifecycle audit reports."""
from __future__ import annotations

import base64
import binascii
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_policy_lifecycle_audit import (
    verify_governance_policy_lifecycle_audit,
    GovernancePolicyLifecycleAuditError,
)

AUDIT_HISTORY_FORMAT = "jarvis-governance-policy-lifecycle-audit-history"
AUDIT_HISTORY_SCHEMA_VERSION = "0.1"
MAX_AUDIT_HISTORY_BYTES = 48 * 1024 * 1024
MAX_AUDIT_HISTORY_ENTRIES = 256


class GovernancePolicyLifecycleAuditHistoryError(ValueError):
    """Portable governance lifecycle audit history is invalid."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernancePolicyLifecycleAuditHistoryError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernancePolicyLifecycleAuditHistoryError("non-finite JSON number")


def build_governance_policy_lifecycle_audit_history(
    audit_payloads: list[bytes], *, stream_id: str, created_at: list[str]
) -> bytes:
    """Build an ordered hash-linked portable history from verified audit reports."""
    if (not isinstance(stream_id, str) or not stream_id.strip()
            or len(stream_id) > 256):
        raise GovernancePolicyLifecycleAuditHistoryError("invalid stream_id")
    if (not isinstance(audit_payloads, list) or not audit_payloads
            or len(audit_payloads) > MAX_AUDIT_HISTORY_ENTRIES
            or not isinstance(created_at, list) or len(created_at) != len(audit_payloads)):
        raise GovernancePolicyLifecycleAuditHistoryError("invalid history entry count")
    entries = []
    previous = None
    for generation, (audit_payload, timestamp) in enumerate(zip(audit_payloads, created_at), 1):
        verified = verify_governance_policy_lifecycle_audit(audit_payload)
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise GovernancePolicyLifecycleAuditHistoryError("created_at must be non-empty text")
        body = {
            "stream_id": stream_id,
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
        "format": AUDIT_HISTORY_FORMAT,
        "schema_version": AUDIT_HISTORY_SCHEMA_VERSION,
        "entries": entries,
    }
    payload = canonical_json({**body, "history_digest": _digest(body)}).encode("utf-8")
    if len(payload) > MAX_AUDIT_HISTORY_BYTES:
        raise GovernancePolicyLifecycleAuditHistoryError("history exceeds size limit")
    return payload


def verify_governance_policy_lifecycle_audit_history(payload: bytes) -> dict:
    """Strictly verify sequence, hash links, embedded audits, and canonical bytes."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_AUDIT_HISTORY_BYTES:
        raise GovernancePolicyLifecycleAuditHistoryError("payload must be non-empty bytes within size limit")
    try:
        history = json.loads(payload.decode("utf-8", errors="strict"),
                             object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
        if not isinstance(history, dict) or set(history) != {
            "format", "schema_version", "entries", "history_digest"
        }:
            raise GovernancePolicyLifecycleAuditHistoryError("history schema mismatch")
        body = {key: value for key, value in history.items() if key != "history_digest"}
        entries = history["entries"]
        if (history["format"] != AUDIT_HISTORY_FORMAT
                or history["schema_version"] != AUDIT_HISTORY_SCHEMA_VERSION
                or history["history_digest"] != _digest(body)
                or canonical_json(history).encode("utf-8") != payload
                or not isinstance(entries, list) or not entries
                or len(entries) > MAX_AUDIT_HISTORY_ENTRIES):
            raise GovernancePolicyLifecycleAuditHistoryError("history format, digest, or canonical form invalid")
        previous = None
        stream_id = None
        verified_entries = []
        for generation, event in enumerate(entries, 1):
            if not isinstance(event, dict) or set(event) != {
                "stream_id", "generation", "previous_event_digest", "created_at",
                "audit_digest", "audit_payload_b64", "event_digest",
            }:
                raise GovernancePolicyLifecycleAuditHistoryError("event schema mismatch")
            if (not isinstance(event["stream_id"], str) or not event["stream_id"].strip()
                    or (stream_id is not None and event["stream_id"] != stream_id)
                    or type(event["generation"]) is not int or event["generation"] != generation
                    or event["previous_event_digest"] != previous
                    or not isinstance(event["created_at"], str) or not event["created_at"].strip()):
                raise GovernancePolicyLifecycleAuditHistoryError("event sequence or linkage invalid")
            stream_id = event["stream_id"]
            event_body = {key: value for key, value in event.items() if key != "event_digest"}
            if event["event_digest"] != _digest(event_body):
                raise GovernancePolicyLifecycleAuditHistoryError("event digest mismatch")
            raw = base64.b64decode(event["audit_payload_b64"], validate=True)
            audit = verify_governance_policy_lifecycle_audit(raw)
            if audit["audit_digest"] != event["audit_digest"]:
                raise GovernancePolicyLifecycleAuditHistoryError("audit payload binding mismatch")
            verified_entries.append({
                "generation": generation,
                "created_at": event["created_at"],
                "audit_digest": event["audit_digest"],
                "event_digest": event["event_digest"],
                "disposition": audit["disposition"],
                "bundle_count": audit["bundle_count"],
            })
            previous = event["event_digest"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError,
            ValueError, binascii.Error, GovernancePolicyLifecycleAuditError) as exc:
        if isinstance(exc, GovernancePolicyLifecycleAuditHistoryError):
            raise
        raise GovernancePolicyLifecycleAuditHistoryError("invalid audit history evidence") from exc
    return {
        "verified": True,
        "stream_id": stream_id,
        "entry_count": len(verified_entries),
        "entries": verified_entries,
        "history_head": previous,
        "history_digest": history["history_digest"],
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "limitations": [
            "history covers only the ordered audit reports embedded in this bundle",
            "created_at values are caller supplied and are not trusted timestamps",
            "unkeyed hashes do not authenticate authorship, custody, or rollback resistance",
            "no database, provider, anchor, source selection, authorization, or execution is used",
        ],
    }
