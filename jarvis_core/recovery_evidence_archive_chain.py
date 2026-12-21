"""Deterministic hash-chain and external inventory contract for archive history.

The chain is a local structural commitment. Anti-truncation is obtained only
when the expected head or inventory is retained independently by the caller.
"""
from __future__ import annotations

from typing import Iterable

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.sqlite_recovery_evidence_archive import (
    RecoveryEvidenceArchiveError,
    SQLiteRecoveryEvidenceArchive,
)

CHAIN_SCHEMA_VERSION = "0.1"
CHAIN_FORMAT = "jarvis-recovery-evidence-archive-chain"


class RecoveryEvidenceArchiveChainError(ValueError):
    """Archive history chain or external inventory is invalid."""


def _digest(value: object) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _is_digest(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    encoded = value[7:]
    return len(encoded) == 64 and all(char in "0123456789abcdef" for char in encoded)


def build_recovery_evidence_archive_chain(
    archive: SQLiteRecoveryEvidenceArchive,
) -> dict:
    """Build a deterministic chain from all currently visible verified archive rows."""
    if not isinstance(archive, SQLiteRecoveryEvidenceArchive):
        raise TypeError("archive must be SQLiteRecoveryEvidenceArchive")
    entries = []
    previous = None
    for sequence, correlation_id in enumerate(sorted(archive.list_correlation_ids()), start=1):
        record = archive.get(correlation_id)
        if record is None:
            raise RecoveryEvidenceArchiveChainError("archive changed during chain construction")
        if not archive.verify_archived(correlation_id):
            raise RecoveryEvidenceArchiveChainError("archive record failed replay verification")
        payload = {
            "correlation_id": record.correlation_id,
            "plan_digest": record.plan_digest,
            "bundle_digest": record.bundle_digest,
            "snapshot_digest": record.snapshot_digest,
            "report_digest": record.report_digest,
            "disposition": record.disposition,
            "archived_at": record.archived_at,
        }
        statement = {
            "sequence": sequence,
            "previous_entry_digest": previous,
            "payload": payload,
        }
        entry_digest = _digest(statement)
        entries.append({**statement, "entry_digest": entry_digest})
        previous = entry_digest
    body = {
        "format": CHAIN_FORMAT,
        "schema_version": CHAIN_SCHEMA_VERSION,
        "entry_count": len(entries),
        "entries": entries,
        "head_digest": previous,
    }
    return {**body, "chain_digest": _digest(body)}


def verify_recovery_evidence_archive_chain(
    chain: dict,
    *,
    expected_head_digest: str | None = None,
    expected_correlation_ids: Iterable[str] | None = None,
) -> bool:
    """Verify chain structure and optionally compare to independently retained pins."""
    if not isinstance(chain, dict) or set(chain) != {
        "format", "schema_version", "entry_count", "entries", "head_digest", "chain_digest",
    }:
        return False
    try:
        if chain["format"] != CHAIN_FORMAT or chain["schema_version"] != CHAIN_SCHEMA_VERSION:
            return False
        entries = chain["entries"]
        if not isinstance(entries, list) or type(chain["entry_count"]) is not int:
            return False
        if chain["entry_count"] != len(entries):
            return False
        previous = None
        ids = []
        for sequence, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict) or set(entry) != {
                "sequence", "previous_entry_digest", "payload", "entry_digest",
            }:
                return False
            if type(entry["sequence"]) is not int or entry["sequence"] != sequence:
                return False
            if entry["previous_entry_digest"] != previous:
                return False
            payload = entry["payload"]
            if not isinstance(payload, dict) or set(payload) != {
                "correlation_id", "plan_digest", "bundle_digest", "snapshot_digest",
                "report_digest", "disposition", "archived_at",
            }:
                return False
            correlation_id = payload["correlation_id"]
            if not isinstance(correlation_id, str) or not correlation_id:
                return False
            for field in ("plan_digest", "bundle_digest", "snapshot_digest", "report_digest"):
                if not _is_digest(payload[field]):
                    return False
            if not isinstance(payload["disposition"], str) or not payload["disposition"]:
                return False
            if not isinstance(payload["archived_at"], str) or not payload["archived_at"]:
                return False
            ids.append(correlation_id)
            statement = {
                "sequence": sequence,
                "previous_entry_digest": previous,
                "payload": payload,
            }
            actual = _digest(statement)
            if entry["entry_digest"] != actual:
                return False
            previous = actual
        if len(ids) != len(set(ids)) or ids != sorted(ids):
            return False
        if chain["head_digest"] != previous:
            return False
        body = {key: value for key, value in chain.items() if key != "chain_digest"}
        if chain["chain_digest"] != _digest(body):
            return False
        if expected_head_digest is not None:
            if not _is_digest(expected_head_digest) or chain["head_digest"] != expected_head_digest:
                return False
        if expected_correlation_ids is not None:
            if isinstance(expected_correlation_ids, (str, bytes)):
                return False
            expected = tuple(expected_correlation_ids)
            if any(not isinstance(item, str) or not item for item in expected):
                return False
            if len(expected) != len(set(expected)):
                return False
            if ids != sorted(expected):
                return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def verify_recovery_evidence_archive_against_current(
    archive: SQLiteRecoveryEvidenceArchive,
    chain: dict,
    *,
    expected_head_digest: str | None = None,
    expected_correlation_ids: Iterable[str] | None = None,
) -> bool:
    """Compare a supplied chain to a freshly rebuilt current archive snapshot."""
    try:
        if not verify_recovery_evidence_archive_chain(
            chain,
            expected_head_digest=expected_head_digest,
            expected_correlation_ids=expected_correlation_ids,
        ):
            return False
        current = build_recovery_evidence_archive_chain(archive)
        return canonical_json(chain) == canonical_json(current)
    except (RecoveryEvidenceArchiveError, RecoveryEvidenceArchiveChainError, TypeError, ValueError):
        return False
