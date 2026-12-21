"""Signed governance-history checkpoint statements and anchor verification.

This module binds a verified portable governance history to an explicitly
scoped, signed checkpoint. Anchor storage is injected by the caller; the
repository currently supplies only a volatile TEST ONLY adapter.
"""
from __future__ import annotations

import re
from datetime import datetime

from jarvis_core.checkpoint_anchor import CheckpointAnchorStore
from jarvis_core.evidence_signing import (
    EvidenceSigningError,
    EvidenceSigningService,
    verify_evidence_signature,
)
from jarvis_core.governance_history_bundle import verify_governance_history_bundle
from jarvis_core.provenance import canonical_json, sha256_digest

GOVERNANCE_CHECKPOINT_DOMAIN = "JARVIS_EVIDENCE_GOVERNANCE_HISTORY_CHECKPOINT"
GOVERNANCE_CHECKPOINT_SCHEMA_VERSION = "0.1"
_GOVERNANCE_CHECKPOINT_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
# Existing governance event/report digests use the repository legacy helper,
# which currently prefixes the already-prefixed sha256_digest result.
_GOVERNANCE_EVIDENCE_DIGEST_RE = re.compile(r"^sha256:(?:sha256:)?[0-9a-f]{64}$")


class GovernanceCheckpointError(ValueError):
    """Raised when a governance checkpoint is malformed or fails verification."""


def _required_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GovernanceCheckpointError(f"{field} must be a non-empty string")
    return value



def _verified_stream_heads(history_bundle_payload: bytes) -> list[dict]:
    try:
        verification = verify_governance_history_bundle(history_bundle_payload)
    except (TypeError, ValueError) as exc:
        raise GovernanceCheckpointError("history bundle failed offline verification") from exc
    heads_by_stream = {}
    for entry in verification["verified_entries"]:
        heads_by_stream[entry["stream_id"]] = {
            "stream_id": entry["stream_id"],
            "generation": entry["generation"],
            "event_digest": entry["event_digest"],
            "governance_digest": entry["governance_digest"],
        }
    return [heads_by_stream[key] for key in sorted(heads_by_stream)]


def build_governance_checkpoint_statement(
    *, checkpoint_id: str, scope_id: str, created_at: str,
    history_bundle_payload: bytes, previous_checkpoint_digest: str | None,
) -> dict:
    """Build a deterministic statement from a fully replay-verified history bundle."""
    _required_text(checkpoint_id, "checkpoint_id")
    _required_text(scope_id, "scope_id")
    _required_text(created_at, "created_at")
    try:
        parsed = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GovernanceCheckpointError("created_at must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceCheckpointError("created_at must include a timezone")
    if previous_checkpoint_digest is not None and (
        not isinstance(previous_checkpoint_digest, str)
        or not _GOVERNANCE_CHECKPOINT_DIGEST_RE.fullmatch(previous_checkpoint_digest)
    ):
        raise GovernanceCheckpointError("previous checkpoint digest is invalid")

    heads = _verified_stream_heads(history_bundle_payload)
    if not heads:
        raise GovernanceCheckpointError("verified history contains no stream heads")
    return {
        "schema_version": GOVERNANCE_CHECKPOINT_SCHEMA_VERSION,
        "checkpoint_id": checkpoint_id,
        "scope_id": scope_id,
        "created_at": created_at,
        "history_bundle_digest": sha256_digest(history_bundle_payload),
        "stream_heads": heads,
        "previous_checkpoint_digest": previous_checkpoint_digest,
        "canonicalization": "jarvis-canonical-json-v1",
    }


def governance_checkpoint_statement_bytes(statement: dict) -> bytes:
    """Validate exact schema and return canonical bytes for signing."""
    required = {
        "schema_version", "checkpoint_id", "scope_id", "created_at",
        "history_bundle_digest", "stream_heads", "previous_checkpoint_digest",
        "canonicalization",
    }
    if not isinstance(statement, dict) or set(statement) != required:
        raise GovernanceCheckpointError("checkpoint statement fields mismatch")
    if (
        statement["schema_version"] != GOVERNANCE_CHECKPOINT_SCHEMA_VERSION
        or statement["canonicalization"] != "jarvis-canonical-json-v1"
    ):
        raise GovernanceCheckpointError("unsupported checkpoint schema or canonicalization")
    _required_text(statement["checkpoint_id"], "checkpoint_id")
    _required_text(statement["scope_id"], "scope_id")
    _required_text(statement["created_at"], "created_at")
    try:
        parsed = datetime.fromisoformat(statement["created_at"].replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise GovernanceCheckpointError("created_at must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceCheckpointError("created_at must include a timezone")
    if not isinstance(statement["history_bundle_digest"], str) or not _GOVERNANCE_CHECKPOINT_DIGEST_RE.fullmatch(statement["history_bundle_digest"]):
        raise GovernanceCheckpointError("history bundle digest is invalid")
    previous = statement["previous_checkpoint_digest"]
    if previous is not None and (
        not isinstance(previous, str) or not _GOVERNANCE_CHECKPOINT_DIGEST_RE.fullmatch(previous)
    ):
        raise GovernanceCheckpointError("previous checkpoint digest is invalid")
    heads = statement["stream_heads"]
    if not isinstance(heads, list) or not heads:
        raise GovernanceCheckpointError("stream_heads must be a non-empty list")
    normalized = []
    seen = set()
    for head in heads:
        if not isinstance(head, dict) or set(head) != {
            "stream_id", "generation", "event_digest", "governance_digest",
        }:
            raise GovernanceCheckpointError("stream head schema mismatch")
        stream_id = _required_text(head["stream_id"], "stream_id")
        if stream_id in seen:
            raise GovernanceCheckpointError("duplicate stream head")
        seen.add(stream_id)
        if type(head["generation"]) is not int or head["generation"] < 1:
            raise GovernanceCheckpointError("stream generation must be positive integer")
        for field in ("event_digest", "governance_digest"):
            if not isinstance(head[field], str) or not _GOVERNANCE_EVIDENCE_DIGEST_RE.fullmatch(head[field]):
                raise GovernanceCheckpointError(f"{field} is invalid")
        normalized.append(head)
    if normalized != sorted(normalized, key=lambda item: item["stream_id"]):
        raise GovernanceCheckpointError("stream heads are not canonically ordered")
    return canonical_json(statement).encode("utf-8")


def create_signed_governance_checkpoint(
    statement: dict, signing_service: EvidenceSigningService,
) -> dict:
    message = governance_checkpoint_statement_bytes(statement)
    return {
        "statement": statement,
        "signature": signing_service.sign(GOVERNANCE_CHECKPOINT_DOMAIN, message),
    }


def verify_signed_governance_checkpoint(
    checkpoint: dict, *, trusted_public_key_b64: str, expected_key_id: str,
    expected_previous_checkpoint_digest: str | None,
    expected_scope_id: str, history_bundle_payload: bytes,
) -> dict:
    if not isinstance(checkpoint, dict) or set(checkpoint) != {"statement", "signature"}:
        raise GovernanceCheckpointError("signed checkpoint envelope schema mismatch")
    statement = checkpoint["statement"]
    signature = checkpoint["signature"]
    message = governance_checkpoint_statement_bytes(statement)
    supplied_bundle_digest = "sha256:" + sha256_digest(history_bundle_payload)
    if statement["history_bundle_digest"] != supplied_bundle_digest:
        raise GovernanceCheckpointError("history bundle digest does not match signed checkpoint")
    if statement["stream_heads"] != _verified_stream_heads(history_bundle_payload):
        raise GovernanceCheckpointError("verified history heads do not match signed checkpoint")
    if statement["scope_id"] != expected_scope_id:
        raise GovernanceCheckpointError("checkpoint scope mismatch")
    if statement["previous_checkpoint_digest"] != expected_previous_checkpoint_digest:
        raise GovernanceCheckpointError("checkpoint does not extend the independently retained head")
    try:
        verified_message = verify_evidence_signature(
            signature,
            trusted_public_key_b64=trusted_public_key_b64,
            expected_domain=GOVERNANCE_CHECKPOINT_DOMAIN,
            expected_key_id=expected_key_id,
        )
    except EvidenceSigningError:
        raise
    if verified_message != message:
        raise GovernanceCheckpointError("signature does not bind the canonical statement")
    digest = sha256_digest(canonical_json(checkpoint).encode("utf-8"))
    return {"statement": statement, "checkpoint_digest": digest}


def verify_and_advance_governance_checkpoint(
    checkpoint: dict, anchor_store: CheckpointAnchorStore, *, expected_scope_id: str,
    history_bundle_payload: bytes,
) -> dict:
    """Verify with an independently provisioned key pin, then CAS-advance the injected anchor."""
    anchor = anchor_store.read()
    if anchor is None:
        raise GovernanceCheckpointError("no independently enrolled governance checkpoint anchor")
    verified = verify_signed_governance_checkpoint(
        checkpoint,
        trusted_public_key_b64=anchor.public_key_b64,
        expected_key_id=anchor.key_id,
        expected_previous_checkpoint_digest=anchor.checkpoint_digest,
        expected_scope_id=expected_scope_id,
        history_bundle_payload=history_bundle_payload,
    )
    updated = anchor_store.advance(
        expected_digest=anchor.checkpoint_digest,
        new_digest=verified["checkpoint_digest"],
    )
    return {
        "statement": verified["statement"],
        "checkpoint_digest": updated.checkpoint_digest,
        "anchor_generation": updated.generation,
    }
