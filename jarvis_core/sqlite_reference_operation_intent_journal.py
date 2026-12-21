"""Durable local intent journal for future monotonic-reference submissions.

The journal persists the exact operation before a caller may attempt submission.
Its phases are local workflow facts, not provider-authenticated status. This
module never calls a provider and is not an independent anti-rollback anchor.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path

from jarvis_core.monotonic_reference import (
    MonotonicReference,
    ReferenceConflict,
    ReferenceOperationRequest,
)
from jarvis_core.monotonic_reference import reference_record_digest
from jarvis_core.provenance import canonical_json


class SQLiteReferenceOperationIntentJournalError(RuntimeError):
    """The local intent journal is unavailable or structurally invalid."""


class ReferenceOperationIntentPhase(str, Enum):
    PREPARED = "prepared"
    SUBMISSION_ATTEMPTED = "submission_attempted"


@dataclass(frozen=True)
class ReferenceOperationIntent:
    request: ReferenceOperationRequest
    expected_reference: MonotonicReference | None
    replacement_reference: MonotonicReference
    created_at: str
    phase: ReferenceOperationIntentPhase


def _record_dict(record: MonotonicReference | None) -> dict | None:
    if record is None:
        return None
    return {
        "repository_instance_id": record.repository_instance_id,
        "generation": record.generation,
        "head_sequence": record.head_sequence,
        "head_digest": record.head_digest,
        "key_id": record.key_id,
        "key_fingerprint": record.key_fingerprint,
        "record_version": record.record_version,
    }


def _request_dict(request: ReferenceOperationRequest) -> dict:
    return {
        "operation_id": request.operation_id,
        "operation": request.operation,
        "repository_instance_id": request.repository_instance_id,
        "prior_generation": request.prior_generation,
        "expected_record_digest": request.expected_record_digest,
        "resulting_record_digest": request.resulting_record_digest,
    }


def _decode_object(raw: str) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    value = json.loads(
        raw,
        object_pairs_hook=pairs,
        parse_constant=lambda item: (_ for _ in ()).throw(ValueError(item)),
    )
    if canonical_json(value) != raw:
        raise ValueError("non-canonical JSON value")
    return value


def _decode_record(value: dict | None) -> MonotonicReference | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {
        "repository_instance_id", "generation", "head_sequence",
        "head_digest", "key_id", "key_fingerprint", "record_version",
    }:
        raise ValueError("invalid reference record fields")
    return MonotonicReference(**value)


def _decode_request(value: dict) -> ReferenceOperationRequest:
    if not isinstance(value, dict) or set(value) != {
        "operation_id", "operation", "repository_instance_id",
        "prior_generation", "expected_record_digest", "resulting_record_digest",
    }:
        raise ValueError("invalid operation request fields")
    return ReferenceOperationRequest(**value)


def _validate_intent(
    request: ReferenceOperationRequest,
    expected: MonotonicReference | None,
    replacement: MonotonicReference,
) -> None:
    if not isinstance(request, ReferenceOperationRequest):
        raise TypeError("request must be a ReferenceOperationRequest")
    if not isinstance(replacement, MonotonicReference):
        raise TypeError("replacement_reference must be a MonotonicReference")
    if replacement.repository_instance_id != request.repository_instance_id:
        raise ReferenceConflict("replacement reference scope mismatch")
    if reference_record_digest(replacement) != request.resulting_record_digest:
        raise ReferenceConflict("replacement reference differs from exact request")
    if request.operation == "enroll":
        if expected is not None or replacement.generation != 1:
            raise ReferenceConflict("enrollment intent must have no prior reference and generation one")
    else:
        if not isinstance(expected, MonotonicReference):
            raise ReferenceConflict("CAS intent requires the complete expected reference")
        if expected.repository_instance_id != request.repository_instance_id:
            raise ReferenceConflict("expected reference scope mismatch")
        if expected.generation != request.prior_generation:
            raise ReferenceConflict("expected reference generation mismatch")
        if reference_record_digest(expected) != request.expected_record_digest:
            raise ReferenceConflict("expected reference differs from exact request")
        if replacement.generation != expected.generation + 1:
            raise ReferenceConflict("replacement generation must advance exactly once")


def _intent_payload(intent: ReferenceOperationIntent) -> tuple[str, str, str, str, str]:
    request_json = canonical_json(_request_dict(intent.request))
    expected_json = canonical_json(_record_dict(intent.expected_reference))
    replacement_json = canonical_json(_record_dict(intent.replacement_reference))
    return (
        intent.request.request_digest,
        request_json,
        expected_json,
        replacement_json,
        intent.created_at,
    )


class SQLiteReferenceOperationIntentJournal:
    """SQLite-backed pre-submission journal; not a remote status authority."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise SQLiteReferenceOperationIntentJournalError(
                "intent journal initialization failed"
            ) from exc

    def _connect(self):
        conn = sqlite3.connect(
            self.path, timeout=self.busy_timeout_ms / 1000, isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            conn.execute("PRAGMA synchronous=FULL")
            mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            synchronous = conn.execute("PRAGMA synchronous").fetchone()[0]
            if str(mode).lower() != "delete" or synchronous != 2:
                raise SQLiteReferenceOperationIntentJournalError(
                    "intent journal durability settings are unavailable"
                )
            return conn
        except BaseException:
            conn.close()
            raise

    def _initialize(self) -> None:
        with closing(self._connect()) as conn:
            integrity = conn.execute("PRAGMA quick_check(1)").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise SQLiteReferenceOperationIntentJournalError(
                    "intent journal SQLite integrity check failed"
                )
            conn.execute("""CREATE TABLE IF NOT EXISTS operation_intents (
                operation_id TEXT NOT NULL PRIMARY KEY,
                request_digest TEXT NOT NULL,
                request_json TEXT NOT NULL,
                expected_reference_json TEXT NOT NULL,
                replacement_reference_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                phase TEXT NOT NULL CHECK (phase IN ('prepared', 'submission_attempted'))
            )""")
            columns = conn.execute("PRAGMA table_info(operation_intents)").fetchall()
            expected = [
                ("operation_id", "TEXT", 1, 1),
                ("request_digest", "TEXT", 1, 0),
                ("request_json", "TEXT", 1, 0),
                ("expected_reference_json", "TEXT", 1, 0),
                ("replacement_reference_json", "TEXT", 1, 0),
                ("created_at", "TEXT", 1, 0),
                ("phase", "TEXT", 1, 0),
            ]
            actual = [
                (row["name"], row["type"].upper(), row["notnull"], row["pk"])
                for row in columns
            ]
            if actual != expected:
                raise SQLiteReferenceOperationIntentJournalError(
                    "intent journal schema mismatch"
                )
            objects = conn.execute(
                "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' "
                "ORDER BY type, name"
            ).fetchall()
            if [(row["type"], row["name"]) for row in objects] != [
                ("table", "operation_intents")
            ]:
                raise SQLiteReferenceOperationIntentJournalError(
                    "unexpected intent journal schema object"
                )
            indexes = conn.execute("PRAGMA index_list(operation_intents)").fetchall()
            if any(row["origin"] != "pk" for row in indexes):
                raise SQLiteReferenceOperationIntentJournalError(
                    "unexpected intent journal index"
                )

    def prepare(
        self,
        request: ReferenceOperationRequest,
        *,
        expected_reference: MonotonicReference | None,
        replacement_reference: MonotonicReference,
        created_at: str | None = None,
    ) -> ReferenceOperationIntent:
        """Durably persist the exact intent before any provider submission."""
        _validate_intent(request, expected_reference, replacement_reference)
        if created_at is None:
            created_at = datetime.now().astimezone().isoformat()
        if not isinstance(created_at, str):
            raise ValueError("created_at must be an ISO-8601 timestamp")
        try:
            parsed = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("created_at must be an ISO-8601 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("created_at must include a timezone")
        candidate = ReferenceOperationIntent(
            request, expected_reference, replacement_reference,
            created_at, ReferenceOperationIntentPhase.PREPARED,
        )
        digest, request_json, expected_json, replacement_json, timestamp = _intent_payload(candidate)
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT request_digest, request_json, expected_reference_json, "
                    "replacement_reference_json, created_at, phase "
                    "FROM operation_intents WHERE operation_id=?",
                    (request.operation_id,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO operation_intents VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (request.operation_id, digest, request_json, expected_json,
                         replacement_json, timestamp, ReferenceOperationIntentPhase.PREPARED.value),
                    )
                    phase = ReferenceOperationIntentPhase.PREPARED
                else:
                    existing = tuple(row[key] for key in (
                        "request_digest", "request_json", "expected_reference_json",
                        "replacement_reference_json",
                    ))
                    proposed = (digest, request_json, expected_json, replacement_json)
                    if existing != proposed:
                        raise ReferenceConflict(
                            "operation ID is already bound to a different durable intent"
                        )
                    phase = ReferenceOperationIntentPhase(row["phase"])
                conn.execute("COMMIT")
                return ReferenceOperationIntent(
                    request, expected_reference, replacement_reference,
                    row["created_at"] if row is not None else timestamp, phase,
                )
        except ReferenceConflict:
            raise
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SQLiteReferenceOperationIntentJournalError(
                "intent journal prepare failed"
            ) from exc

    def mark_submission_attempted(
        self, operation_id: str, *, request_digest: str,
    ) -> ReferenceOperationIntent:
        """Persist the irreversible attempt marker before network submission.

        Once this succeeds, a crash/timeout must be treated as an unknown remote
        outcome. Recovery may query or retry only the same operation ID and
        exact request; it must not mint a replacement intent.
        """
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise ValueError("operation_id must be non-empty")
        if (not isinstance(request_digest, str) or len(request_digest) != 71
                or not request_digest.startswith("sha256:")
                or any(char not in "0123456789abcdef" for char in request_digest[7:])):
            raise ValueError("request_digest must be a SHA-256 digest")
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT request_digest FROM operation_intents WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    raise ReferenceConflict("cannot mark an unknown operation intent")
                if row["request_digest"] != request_digest:
                    raise ReferenceConflict("operation intent request digest mismatch")
                conn.execute(
                    "UPDATE operation_intents SET phase=? WHERE operation_id=? AND phase=?",
                    (ReferenceOperationIntentPhase.SUBMISSION_ATTEMPTED.value,
                     operation_id, ReferenceOperationIntentPhase.PREPARED.value),
                )
                conn.execute("COMMIT")
        except ReferenceConflict:
            raise
        except sqlite3.Error as exc:
            raise SQLiteReferenceOperationIntentJournalError(
                "intent journal phase update failed"
            ) from exc
        result = self.get(operation_id)
        if result is None:
            raise SQLiteReferenceOperationIntentJournalError(
                "intent disappeared after phase update"
            )
        return result

    def _decode_row(self, row) -> ReferenceOperationIntent:
        request = _decode_request(_decode_object(row["request_json"]))
        expected = _decode_record(_decode_object(row["expected_reference_json"]))
        replacement = _decode_record(_decode_object(row["replacement_reference_json"]))
        if request.operation_id != row["operation_id"]:
            raise ValueError("intent operation ID mismatch")
        if request.request_digest != row["request_digest"]:
            raise ValueError("intent request digest mismatch")
        _validate_intent(request, expected, replacement)
        phase = ReferenceOperationIntentPhase(row["phase"])
        created_at = row["created_at"]
        parsed = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("intent timestamp is not timezone-aware")
        return ReferenceOperationIntent(request, expected, replacement, created_at, phase)

    def get(self, operation_id: str) -> ReferenceOperationIntent | None:
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise ValueError("operation_id must be non-empty")
        try:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT * FROM operation_intents WHERE operation_id=?",
                    (operation_id,),
                ).fetchone()
                return None if row is None else self._decode_row(row)
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SQLiteReferenceOperationIntentJournalError(
                "intent journal read failed"
            ) from exc

    def list_pending(self) -> list[ReferenceOperationIntent]:
        """Return all locally prepared or attempted intents in stable order."""
        try:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT * FROM operation_intents ORDER BY created_at, operation_id"
                ).fetchall()
                return [self._decode_row(row) for row in rows]
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SQLiteReferenceOperationIntentJournalError(
                "intent journal recovery scan failed"
            ) from exc
