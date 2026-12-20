"""Durable, metadata-only provider source acquisition intent ledger.

This repository never performs DNS, sockets, TLS, HTTP, source retrieval or transport.
The caller must commit a reservation before any future transport side effect.
"""
from __future__ import annotations

import re
import sqlite3
import uuid
from dataclasses import dataclass
from typing import Any


class ProviderAcquisitionStoreError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_SHA256_REF = re.compile(r"^sha256:[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def _required(value: Any, *, maximum: int = 128) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= maximum and value.strip() == value


def _digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_DIGEST.fullmatch(value))


def _digest_ref(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_REF.fullmatch(value))


@dataclass(frozen=True, slots=True)
class ProviderAcquisitionIntent:
    request_id: str
    idempotency_key: str
    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_digest: str
    endpoint_trust_revision: int
    evidence_id: str
    evidence_revision: int
    evidence_digest: str
    evidence_trust_revision: int
    source_locator_digest: str
    request_plan_digest: str
    expected_source_sha256: str
    expected_media_type: str
    method: str
    created_at: str


@dataclass(frozen=True, slots=True)
class ProviderAcquisitionReceipt:
    request_id: str
    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_digest: str
    source_locator_digest: str
    request_plan_digest: str
    artifact_sha256: str
    media_type: str
    byte_size: int


class SQLiteProviderAcquisitionStore:
    """Core-owned SQLite ledger. The caller owns connection lifecycle."""

    def __init__(self, conn: sqlite3.Connection, *, max_intents: int = 1024):
        if type(max_intents) is not int or not 1 <= max_intents <= 100_000:
            raise ProviderAcquisitionStoreError("CAPACITY_INVALID")
        self._conn = conn
        self._conn.row_factory = sqlite3.Row
        self._max_intents = max_intents

    @staticmethod
    def _validate_intent(item: ProviderAcquisitionIntent) -> None:
        if not isinstance(item, ProviderAcquisitionIntent):
            raise ProviderAcquisitionStoreError("INTENT_INVALID")
        for name in ("request_id", "provider_id", "endpoint_id", "evidence_id"):
            if not _required(getattr(item, name)) or not _ID.fullmatch(getattr(item, name)):
                raise ProviderAcquisitionStoreError("INTENT_INVALID")
        if not _required(item.idempotency_key, maximum=256):
            raise ProviderAcquisitionStoreError("INTENT_INVALID")
        for name in ("endpoint_revision", "endpoint_trust_revision",
                     "evidence_revision", "evidence_trust_revision"):
            value = getattr(item, name)
            if type(value) is not int or value < 1:
                raise ProviderAcquisitionStoreError("INTENT_INVALID")
        for name in ("endpoint_identity_digest", "evidence_digest",
                     "source_locator_digest", "request_plan_digest"):
            if not _digest_ref(getattr(item, name)):
                raise ProviderAcquisitionStoreError("INTENT_INVALID")
        if not _digest(item.expected_source_sha256):
            raise ProviderAcquisitionStoreError("INTENT_INVALID")
        if (not _required(item.expected_media_type, maximum=128)
                or "/" not in item.expected_media_type
                or any(ch in item.expected_media_type for ch in "\r\n;")):
            raise ProviderAcquisitionStoreError("INTENT_INVALID")
        if item.method not in {"GET", "HEAD"}:
            raise ProviderAcquisitionStoreError("INTENT_INVALID")
        if not _required(item.created_at, maximum=64):
            raise ProviderAcquisitionStoreError("INTENT_INVALID")

    def reserve(self, intent: ProviderAcquisitionIntent) -> dict[str, Any]:
        """Atomically persist intent + reservation event; no transport is called here."""
        self._validate_intent(intent)
        values = (
            intent.request_id, intent.idempotency_key, intent.provider_id,
            intent.endpoint_id, intent.endpoint_revision, intent.endpoint_identity_digest,
            intent.endpoint_trust_revision, intent.evidence_id, intent.evidence_revision,
            intent.evidence_digest, intent.evidence_trust_revision,
            intent.source_locator_digest, intent.request_plan_digest,
            intent.expected_source_sha256, intent.expected_media_type, intent.method,
            "reserved", intent.created_at,
        )
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            unresolved = self._conn.execute(
                "SELECT request_id FROM provider_acquisition_intents WHERE status='reserved' LIMIT 1"
            ).fetchone()
            if unresolved is not None:
                raise ProviderAcquisitionStoreError("UNRESOLVED_INTENT_REQUIRES_RECONCILIATION")
            count = self._conn.execute(
                "SELECT count(*) FROM provider_acquisition_intents"
            ).fetchone()[0]
            if count >= self._max_intents:
                raise ProviderAcquisitionStoreError("LEDGER_CAPACITY_EXHAUSTED")
            self._conn.execute(
                """INSERT INTO provider_acquisition_intents(
                    request_id,idempotency_key,provider_id,endpoint_id,endpoint_revision,
                    endpoint_identity_digest,endpoint_trust_revision,evidence_id,evidence_revision,
                    evidence_digest,evidence_trust_revision,source_locator_digest,request_plan_digest,
                    expected_source_sha256,expected_media_type,method,status,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", values,
            )
            self._conn.execute(
                """INSERT INTO provider_acquisition_events(
                    event_id,request_id,event_type,occurred_at,outcome_code
                ) VALUES(?,?,'intent_reserved',?,'reserved')""",
                (uuid.uuid4().hex, intent.request_id, intent.created_at),
            )
            self._conn.commit()
            return self.get_intent(intent.request_id)
        except ProviderAcquisitionStoreError:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            if self._conn.in_transaction:
                self._conn.rollback()
            message = str(exc).lower()
            code = "IDEMPOTENCY_OR_REQUEST_DUPLICATE" if "unique" in message or "primary key" in message else "LEDGER_CONSTRAINT_REJECTED"
            raise ProviderAcquisitionStoreError(code) from exc
        except sqlite3.DatabaseError as exc:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise ProviderAcquisitionStoreError("LEDGER_STORAGE_ERROR") from exc

    def complete(self, receipt: ProviderAcquisitionReceipt, *, finished_at: str) -> dict[str, Any]:
        """Commit only a receipt matching every immutable intent binding and expected bytes."""
        if not isinstance(receipt, ProviderAcquisitionReceipt):
            raise ProviderAcquisitionStoreError("RECEIPT_INVALID")
        if (not _required(receipt.request_id) or not _required(receipt.provider_id)
                or not _required(receipt.endpoint_id) or type(receipt.endpoint_revision) is not int
                or receipt.endpoint_revision < 1 or not _digest_ref(receipt.endpoint_identity_digest)
                or not _digest_ref(receipt.source_locator_digest)
                or not _digest_ref(receipt.request_plan_digest)
                or not _digest(receipt.artifact_sha256)
                or not _required(receipt.media_type, maximum=128)
                or type(receipt.byte_size) is not int or not 0 <= receipt.byte_size <= 5 * 1024 * 1024
                or not _required(finished_at, maximum=64)):
            raise ProviderAcquisitionStoreError("RECEIPT_INVALID")
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT * FROM provider_acquisition_intents WHERE request_id=?",
                (receipt.request_id,),
            ).fetchone()
            if row is None:
                raise ProviderAcquisitionStoreError("INTENT_NOT_FOUND")
            exact = (
                row["status"] == "reserved"
                and row["provider_id"] == receipt.provider_id
                and row["endpoint_id"] == receipt.endpoint_id
                and row["endpoint_revision"] == receipt.endpoint_revision
                and row["endpoint_identity_digest"] == receipt.endpoint_identity_digest
                and row["source_locator_digest"] == receipt.source_locator_digest
                and row["request_plan_digest"] == receipt.request_plan_digest
                and row["expected_source_sha256"] == receipt.artifact_sha256
                and row["expected_media_type"] == receipt.media_type
            )
            if not exact:
                raise ProviderAcquisitionStoreError("RECEIPT_BINDING_MISMATCH")
            changed = self._conn.execute(
                """UPDATE provider_acquisition_intents
                   SET status='completed',finished_at=?,outcome_code='accepted',
                       artifact_sha256=?,artifact_size=?
                   WHERE request_id=? AND status='reserved'""",
                (finished_at, receipt.artifact_sha256, receipt.byte_size, receipt.request_id),
            )
            if changed.rowcount != 1:
                raise ProviderAcquisitionStoreError("INTENT_STATE_CONFLICT")
            self._conn.execute(
                """INSERT INTO provider_acquisition_events(
                    event_id,request_id,event_type,occurred_at,outcome_code,artifact_sha256,artifact_size
                ) VALUES(?,?,'acquisition_completed',?,'accepted',?,?)""",
                (uuid.uuid4().hex, receipt.request_id, finished_at,
                 receipt.artifact_sha256, receipt.byte_size),
            )
            self._conn.commit()
            return self.get_intent(receipt.request_id)
        except ProviderAcquisitionStoreError:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise
        except sqlite3.DatabaseError as exc:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise ProviderAcquisitionStoreError("LEDGER_STORAGE_ERROR") from exc

    def finish(self, request_id: str, *, status: str, outcome_code: str,
               finished_at: str) -> dict[str, Any]:
        """Persist a failed/cancelled outcome without artifact metadata."""
        event_types = {
            "failed": "acquisition_failed",
            "cancelled": "acquisition_cancelled",
        }
        if (not _required(request_id) or status not in event_types
                or not _required(outcome_code, maximum=64)
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", outcome_code)
                or not _required(finished_at, maximum=64)):
            raise ProviderAcquisitionStoreError("TERMINAL_OUTCOME_INVALID")
        return self._finish_reserved(
            request_id, status=status, event_type=event_types[status],
            outcome_code=outcome_code, finished_at=finished_at,
        )

    def reconcile_interrupted(self, request_id: str, *, finished_at: str) -> dict[str, Any]:
        """Explicitly mark an uncertain reservation interrupted; never replay it."""
        if not _required(request_id) or not _required(finished_at, maximum=64):
            raise ProviderAcquisitionStoreError("RECONCILIATION_INVALID")
        return self._finish_reserved(
            request_id, status="interrupted", event_type="acquisition_interrupted",
            outcome_code="process_interrupted", finished_at=finished_at,
        )

    def _finish_reserved(self, request_id: str, *, status: str, event_type: str,
                         outcome_code: str, finished_at: str) -> dict[str, Any]:
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            changed = self._conn.execute(
                """UPDATE provider_acquisition_intents
                   SET status=?,finished_at=?,outcome_code=?
                   WHERE request_id=? AND status='reserved'""",
                (status, finished_at, outcome_code, request_id),
            )
            if changed.rowcount != 1:
                exists = self._conn.execute(
                    "SELECT 1 FROM provider_acquisition_intents WHERE request_id=?",
                    (request_id,),
                ).fetchone()
                raise ProviderAcquisitionStoreError(
                    "INTENT_NOT_FOUND" if exists is None else "INTENT_STATE_CONFLICT"
                )
            self._conn.execute(
                """INSERT INTO provider_acquisition_events(
                    event_id,request_id,event_type,occurred_at,outcome_code
                ) VALUES(?,?,?,?,?)""",
                (uuid.uuid4().hex, request_id, event_type, finished_at, outcome_code),
            )
            self._conn.commit()
            return self.get_intent(request_id)
        except ProviderAcquisitionStoreError:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise
        except sqlite3.DatabaseError as exc:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise ProviderAcquisitionStoreError("LEDGER_STORAGE_ERROR") from exc

    def list_unresolved(self, *, limit: int = 256) -> tuple[dict[str, Any], ...]:
        if type(limit) is not int or not 1 <= limit <= 4096:
            raise ProviderAcquisitionStoreError("READ_LIMIT_INVALID")
        rows = self._conn.execute(
            """SELECT * FROM provider_acquisition_intents
               WHERE status='reserved' ORDER BY created_at,request_id LIMIT ?""",
            (limit,),
        ).fetchall()
        return tuple(dict(row) for row in rows)

    def get_intent(self, request_id: str) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT * FROM provider_acquisition_intents WHERE request_id=?",
            (request_id,),
        ).fetchone()
        if row is None:
            raise ProviderAcquisitionStoreError("INTENT_NOT_FOUND")
        return dict(row)

    def list_events(self, request_id: str) -> tuple[dict[str, Any], ...]:
        rows = self._conn.execute(
            """SELECT event_id,request_id,event_type,occurred_at,outcome_code,
                      artifact_sha256,artifact_size
               FROM provider_acquisition_events WHERE request_id=?
               ORDER BY rowid""", (request_id,),
        ).fetchall()
        return tuple(dict(row) for row in rows)
