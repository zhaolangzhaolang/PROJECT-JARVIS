"""Build deterministic checkpoint heads from Core-verified Trust Root history.

This adapter consumes SQLiteTaskRepository's strict V0.2 evidence reader. It does
not query raw event rows itself, mutate storage, or treat unverified rows as evidence.
"""
from __future__ import annotations

from typing import Protocol, Any

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.evidence_checkpoint import build_checkpoint_statement


class TrustRootEvidenceReader(Protocol):
    def get_skill_trust_root_evidence_v02(self, *, key_id: str) -> dict[str, Any]: ...


class TrustRootSnapshotError(ValueError):
    """Raised when the repository cannot produce a complete verified snapshot."""


def build_verified_trust_root_heads(repository: TrustRootEvidenceReader) -> list[dict[str, object]]:
    """Read one consistent SQLite snapshot and validate every full trust-root chain."""
    connection = getattr(repository, "conn", None)
    if connection is None or not hasattr(connection, "execute"):
        raise TrustRootSnapshotError("repository must expose its Core-owned read connection")
    if getattr(connection, "in_transaction", False):
        raise TrustRootSnapshotError("repository connection already has an active transaction")

    try:
        # Pin one SQLite snapshot across enumeration and all evidence-reader queries.
        # This transaction issues no data-changing SQL.
        connection.execute("BEGIN")
        rows = connection.execute(
            "SELECT key_id FROM skill_trust_roots ORDER BY key_id"
        ).fetchall()
        key_ids = [row["key_id"] if hasattr(row, "keys") else row[0] for row in rows]
        if len(key_ids) != len(set(key_ids)):
            raise TrustRootSnapshotError("Trust Root key index contains duplicates")
        heads: list[dict[str, object]] = []
        for key_id in sorted(key_ids):
            try:
                evidence = repository.get_skill_trust_root_evidence_v02(key_id=key_id)
            except Exception as exc:
                raise TrustRootSnapshotError(f"Trust Root evidence rejected for {key_id}") from exc
            if not isinstance(evidence, dict) or evidence.get("key_id") != key_id:
                raise TrustRootSnapshotError(f"Trust Root reader returned mismatched identity for {key_id}")
            revision = evidence.get("root_revision")
            events = evidence.get("events")
            if type(revision) is not int or revision not in (1, 2):
                raise TrustRootSnapshotError(f"unsupported Trust Root revision for {key_id}")
            if not isinstance(events, list) or len(events) != revision:
                raise TrustRootSnapshotError(f"incomplete Trust Root event history for {key_id}")
            event_digest = sha256_digest(canonical_json(events).encode("utf-8"))
            heads.append({
                "key_id": key_id,
                "revision": revision,
                "event_digest": event_digest,
            })
        connection.commit()
        return heads
    except Exception:
        if getattr(connection, "in_transaction", False):
            connection.rollback()
        raise


def build_trust_root_checkpoint_statement(
    repository: TrustRootEvidenceReader,
    *,
    checkpoint_id: str,
    created_at: str,
    repository_instance_id: str,
    previous_checkpoint_digest: str | None,
) -> dict[str, object]:
    """Build a canonical statement exclusively from strict repository evidence reads."""
    heads = build_verified_trust_root_heads(repository)
    return build_checkpoint_statement(
        checkpoint_id=checkpoint_id,
        created_at=created_at,
        repository_instance_id=repository_instance_id,
        trust_root_revision_heads=heads,
        previous_checkpoint_digest=previous_checkpoint_digest,
    )
