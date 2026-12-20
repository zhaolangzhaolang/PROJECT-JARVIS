"""Canonical Trust Root checkpoint statement construction.

This module is deliberately storage- and provider-agnostic. It creates the exact
statement bytes to be signed; it does not read SQLite, retain checkpoints, or
select a signing key.
"""
from __future__ import annotations

import re
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest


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


def checkpoint_statement_bytes(statement: dict[str, object]) -> bytes:
    """Return canonical bytes; callers must sign these bytes under CHECKPOINT_DOMAIN."""
    if not isinstance(statement, dict) or statement.get("canonicalization") != CANONICALIZATION:
        raise CheckpointValidationError("unsupported checkpoint canonicalization")
    return canonical_json(statement).encode("utf-8")


def checkpoint_statement_digest(statement: dict[str, object]) -> str:
    """Return the digest of the canonical unsigned statement."""
    return sha256_digest(checkpoint_statement_bytes(statement))
