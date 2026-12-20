"""Canonical Trust Root checkpoint statement construction.

This module is deliberately storage- and provider-agnostic. It creates the exact
statement bytes to be signed; it does not read SQLite, retain checkpoints, or
select a signing key.
"""
from __future__ import annotations

import re
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.evidence_signing import EvidenceSigningError, EvidenceSigningService, verify_evidence_signature
from jarvis_core.checkpoint_anchor import CheckpointAnchorError, CheckpointAnchorStore


CANONICALIZATION = "jarvis-canonical-json-v1"
CHECKPOINT_DOMAIN = "JARVIS_EVIDENCE_TRUST_ROOT_CHECKPOINT"
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class CheckpointValidationError(ValueError):
    """Raised when checkpoint input is incomplete or ambiguous."""


def _required_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CheckpointValidationError(f"{field} must be a non-empty string")
    return value


def build_checkpoint_statement(
    *,
    checkpoint_id: str,
    created_at: str,
    repository_instance_id: str,
    trust_root_revision_heads: list[dict[str, object]],
    previous_checkpoint_digest: str | None,
) -> dict[str, object]:
    """Build a deterministic checkpoint statement from already-verified evidence heads."""
    _required_text(checkpoint_id, "checkpoint_id")
    _required_text(repository_instance_id, "repository_instance_id")
    _required_text(created_at, "created_at")
    try:
        parsed_time = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CheckpointValidationError("created_at must be an ISO-8601 timestamp") from exc
    if parsed_time.tzinfo is None or parsed_time.utcoffset() is None:
        raise CheckpointValidationError("created_at must include a timezone")

    if previous_checkpoint_digest is not None and (
        not isinstance(previous_checkpoint_digest, str)
        or not _DIGEST_RE.fullmatch(previous_checkpoint_digest)
    ):
        raise CheckpointValidationError("previous_checkpoint_digest must be null or a SHA-256 digest")

    if not isinstance(trust_root_revision_heads, list):
        raise CheckpointValidationError("trust_root_revision_heads must be a list")
    normalized_heads: list[dict[str, object]] = []
    seen_key_ids: set[str] = set()
    for head in trust_root_revision_heads:
        if not isinstance(head, dict) or set(head) != {"key_id", "revision", "event_digest"}:
            raise CheckpointValidationError("each revision head must contain exactly key_id, revision, event_digest")
        key_id = _required_text(head["key_id"], "key_id")
        revision = head["revision"]
        event_digest = head["event_digest"]
        if key_id in seen_key_ids:
            raise CheckpointValidationError("duplicate trust root key_id")
        if type(revision) is not int or revision < 1:
            raise CheckpointValidationError("revision must be a positive integer")
        if not isinstance(event_digest, str) or not _DIGEST_RE.fullmatch(event_digest):
            raise CheckpointValidationError("event_digest must be a SHA-256 digest")
        seen_key_ids.add(key_id)
        normalized_heads.append({
            "key_id": key_id,
            "revision": revision,
            "event_digest": event_digest,
        })

    normalized_heads.sort(key=lambda item: str(item["key_id"]))
    return {
        "schema_version": "0.1",
        "checkpoint_id": checkpoint_id,
        "created_at": created_at,
        "repository_instance_id": repository_instance_id,
        "trust_root_revision_heads": normalized_heads,
        "previous_checkpoint_digest": previous_checkpoint_digest,
        "canonicalization": CANONICALIZATION,
    }


def validate_checkpoint_statement(statement: dict[str, object]) -> dict[str, object]:
    """Validate the complete versioned schema and canonical head ordering."""
    required = {
        "schema_version", "checkpoint_id", "created_at", "repository_instance_id",
        "trust_root_revision_heads", "previous_checkpoint_digest", "canonicalization",
    }
    if not isinstance(statement, dict) or set(statement) != required:
        raise CheckpointValidationError("checkpoint statement fields are missing or unexpected")
    if statement["schema_version"] != "0.1":
        raise CheckpointValidationError("unsupported checkpoint schema version")
    if statement["canonicalization"] != CANONICALIZATION:
        raise CheckpointValidationError("unsupported checkpoint canonicalization")
    try:
        normalized = build_checkpoint_statement(
            checkpoint_id=statement["checkpoint_id"],
            created_at=statement["created_at"],
            repository_instance_id=statement["repository_instance_id"],
            trust_root_revision_heads=statement["trust_root_revision_heads"],
            previous_checkpoint_digest=statement["previous_checkpoint_digest"],
        )
    except (TypeError, KeyError) as exc:
        raise CheckpointValidationError("checkpoint statement has invalid field types") from exc
    if normalized != statement:
        raise CheckpointValidationError("checkpoint statement is not in canonical schema form")
    return normalized


def checkpoint_statement_bytes(statement: dict[str, object]) -> bytes:
    """Return canonical bytes; callers must sign these bytes under CHECKPOINT_DOMAIN."""
    validated = validate_checkpoint_statement(statement)
    return canonical_json(validated).encode("utf-8")


def checkpoint_statement_digest(statement: dict[str, object]) -> str:
    """Return the digest of the canonical unsigned statement."""
    return sha256_digest(checkpoint_statement_bytes(statement))


def create_signed_checkpoint(statement: dict[str, object], signing_service: EvidenceSigningService) -> dict[str, object]:
    """Sign canonical statement bytes using an explicitly configured Core service."""
    message = checkpoint_statement_bytes(statement)
    signature = signing_service.sign(CHECKPOINT_DOMAIN, message)
    return {"statement": statement, "signature": signature}


def verify_signed_checkpoint(
    checkpoint: dict[str, object], *, trusted_public_key_b64: str,
    expected_key_id: str, expected_previous_checkpoint_digest: str | None,
) -> dict[str, object]:
    """Verify with an externally pinned key and independently retained chain head."""
    if not isinstance(checkpoint, dict) or set(checkpoint) != {"statement", "signature"}:
        raise CheckpointValidationError("signed checkpoint must contain exactly statement and signature")
    statement, signature = checkpoint["statement"], checkpoint["signature"]
    if not isinstance(statement, dict) or not isinstance(signature, dict):
        raise CheckpointValidationError("statement and signature must be objects")
    message = checkpoint_statement_bytes(statement)
    try:
        verified_message = verify_evidence_signature(
            signature, trusted_public_key_b64=trusted_public_key_b64,
            expected_domain=CHECKPOINT_DOMAIN, expected_key_id=expected_key_id,
        )
    except EvidenceSigningError:
        raise
    if verified_message != message:
        raise CheckpointValidationError("signature message does not match canonical checkpoint statement")
    if statement.get("previous_checkpoint_digest") != expected_previous_checkpoint_digest:
        raise CheckpointValidationError("checkpoint does not extend the independently retained checkpoint")
    digest = sha256_digest(canonical_json(checkpoint).encode("utf-8"))
    return {"statement": statement, "checkpoint_digest": digest}


def verify_and_advance_checkpoint(
    checkpoint: dict[str, object], anchor_store: CheckpointAnchorStore
) -> dict[str, object]:
    """Verify against the independently pinned anchor, then advance it using CAS."""
    anchor = anchor_store.read()
    if anchor is None:
        raise CheckpointValidationError("no independently enrolled checkpoint anchor")
    verified = verify_signed_checkpoint(
        checkpoint,
        trusted_public_key_b64=anchor.public_key_b64,
        expected_key_id=anchor.key_id,
        expected_previous_checkpoint_digest=anchor.checkpoint_digest,
    )
    updated = anchor_store.advance(
        expected_digest=anchor.checkpoint_digest,
        new_digest=verified["checkpoint_digest"],
    )
    return {"statement": verified["statement"], "checkpoint_digest": updated.checkpoint_digest}
