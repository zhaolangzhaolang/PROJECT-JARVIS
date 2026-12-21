"""Local durable idempotency ledger for monotonic-reference operations.

This SQLite ledger records caller-observed operation states. It is not the
external monotonic authority, does not execute provider calls, and cannot
prove remote commit status or resist rollback of its own database file.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from jarvis_core.monotonic_reference import (
    MonotonicReference, ReferenceConflict, ReferenceOperationRequest, ReferenceRejected,
    ReferenceOperationStatus, ReferenceOperationStatusResponse, ReferenceReceipt,
    reference_record_digest, validate_operation_status_response,
    verify_reference_operation_status_response,
)
from jarvis_core.provenance import canonical_json
from jarvis_core.retained_history_chain import (
    build_retained_history_chain, retained_history_chain_head,
)


class SQLiteMonotonicReferenceOperationLedgerError(RuntimeError):
    """The local operation ledger is unavailable or structurally invalid."""


def _record_dict(record: MonotonicReference | None) -> dict | None:
    if record is None:
        return None
    return {
        "repository_instance_id": record.repository_instance_id,
        "generation": record.generation, "head_sequence": record.head_sequence,
        "head_digest": record.head_digest, "key_id": record.key_id,
        "key_fingerprint": record.key_fingerprint, "record_version": record.record_version,
    }


def _receipt_dict(receipt: ReferenceReceipt | None) -> dict | None:
    if receipt is None:
        return None
    return {
        "operation_id": receipt.operation_id,
        "repository_instance_id": receipt.repository_instance_id,
        "prior_generation": receipt.prior_generation,
        "resulting_generation": receipt.resulting_generation,
        "resulting_record_digest": receipt.resulting_record_digest,
    }


def _request_dict(request: ReferenceOperationRequest) -> dict:
    return {
        "operation_id": request.operation_id, "operation": request.operation,
        "repository_instance_id": request.repository_instance_id,
        "prior_generation": request.prior_generation,
        "expected_record_digest": request.expected_record_digest,
        "resulting_record_digest": request.resulting_record_digest,
    }


def _decode_json(raw: str) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs,
                       parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    if not isinstance(value, dict) or canonical_json(value) != raw:
        raise ValueError("non-canonical JSON object")
    return value


def _decode_json_list(raw: str) -> list:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    value = json.loads(
        raw, object_pairs_hook=pairs,
        parse_constant=lambda item: (_ for _ in ()).throw(ValueError(item)),
    )
    if not isinstance(value, list) or canonical_json(value) != raw:
        raise ValueError("non-canonical JSON list")
    for entry in value:
        if not isinstance(entry, dict) or set(entry) != {"response", "signature_envelope"}:
            raise ValueError("invalid verification history entry")
        if not isinstance(entry["response"], dict) or not isinstance(entry["signature_envelope"], dict):
            raise ValueError("invalid verification history entry shape")
        if set(entry["signature_envelope"]) != {
            "schema_version", "domain", "algorithm", "key_id",
            "key_fingerprint", "message_b64", "signature_b64",
        } or any(not isinstance(item, str) for item in entry["signature_envelope"].values()):
            raise ValueError("invalid historical signature envelope")
    return value



def _validate_history_status_sequence(history: list[dict]) -> None:
    """Reject impossible status regressions in the retained observation order."""
    terminal = {
        ReferenceOperationStatus.COMMITTED,
        ReferenceOperationStatus.CONFLICT,
    }
    previous = None
    for entry in history:
        try:
            current = ReferenceOperationStatus(entry["response"]["status"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("invalid verification history status") from exc
        if previous in terminal and current is not previous:
            raise ValueError("terminal verification history status cannot change")
        if (
            previous is ReferenceOperationStatus.UNKNOWN
            and current is ReferenceOperationStatus.NOT_SUBMITTED
        ):
            raise ValueError("verification history status regressed")
        previous = current



def _response_payload(response: ReferenceOperationStatusResponse) -> str:
    return canonical_json({
        "operation_id": response.operation_id,
        "request_digest": response.request_digest,
        "status": response.status.value,
        "receipt": _receipt_dict(response.receipt),
        "resulting_record": _record_dict(response.resulting_record),
    })


def _decode_response(raw: str) -> ReferenceOperationStatusResponse:
    value = _decode_json(raw)
    if set(value) != {"operation_id", "request_digest", "status", "receipt", "resulting_record"}:
        raise ValueError("invalid ledger response fields")
    receipt = ReferenceReceipt(**value["receipt"]) if value["receipt"] is not None else None
    record = MonotonicReference(**value["resulting_record"]) if value["resulting_record"] is not None else None
    return ReferenceOperationStatusResponse(
        value["operation_id"], value["request_digest"],
        ReferenceOperationStatus(value["status"]), receipt, record,
    )


def _validate_row_evidence(row, request: ReferenceOperationRequest) -> list[dict]:
    """Validate the row's signed history and current signed projection together."""
    if (
        row["request_digest"] != request.request_digest
        or row["request_json"] != canonical_json(_request_dict(request))
    ):
        raise ReferenceConflict("operation ID is bound to a different request")
    history = _decode_json_list(row["verification_history_json"])
    for entry in history:
        historical_response = _decode_response(canonical_json(entry["response"]))
        validate_operation_status_response(historical_response, request)
    _validate_history_status_sequence(history)
    current_response = _decode_response(row["response_json"])
    validate_operation_status_response(current_response, request)
    current_envelope = (
        _decode_json(row["verification_json"])
        if row["verification_json"] is not None else None
    )
    if current_envelope is not None:
        if not history or history[-1]["signature_envelope"] != current_envelope:
            raise ValueError("current verification envelope is absent from history")
        if _response_payload(current_response) != canonical_json(history[-1]["response"]):
            raise ValueError("current signed response does not match history tail")
    return history


class SQLiteMonotonicReferenceOperationLedger:
    """Durable local observation ledger; SQLite file is not an independent trust anchor."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise SQLiteMonotonicReferenceOperationLedgerError("ledger initialization failed") from exc

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=self.busy_timeout_ms / 1000,
                               isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            conn.execute("PRAGMA synchronous=FULL")
            journal_mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            synchronous = conn.execute("PRAGMA synchronous").fetchone()[0]
            if str(journal_mode).lower() != "delete" or synchronous != 2:
                raise SQLiteMonotonicReferenceOperationLedgerError(
                    "ledger SQLite durability settings are unavailable"
                )
            return conn
        except BaseException:
            conn.close()
            raise

    def _initialize(self):
        with closing(self._connect()) as conn:
            integrity = conn.execute("PRAGMA quick_check(1)").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise SQLiteMonotonicReferenceOperationLedgerError(
                    "ledger SQLite integrity check failed"
                )
            conn.execute("""CREATE TABLE IF NOT EXISTS operation_ledger (
                operation_id TEXT NOT NULL PRIMARY KEY,
                request_digest TEXT NOT NULL,
                request_json TEXT NOT NULL,
                response_json TEXT NOT NULL,
                verification_json TEXT,
                verification_history_json TEXT NOT NULL
            )""")
            columns = conn.execute("PRAGMA table_info(operation_ledger)").fetchall()
            expected = [("operation_id", "TEXT", 1, 1),
                        ("request_digest", "TEXT", 1, 0),
                        ("request_json", "TEXT", 1, 0),
                        ("response_json", "TEXT", 1, 0),
                        ("verification_json", "TEXT", 0, 0),
                        ("verification_history_json", "TEXT", 1, 0)]
            actual = [(r["name"], r["type"].upper(), r["notnull"], r["pk"]) for r in columns]
            if actual != expected:
                raise SQLiteMonotonicReferenceOperationLedgerError("ledger schema mismatch")
            triggers = conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='trigger' AND tbl_name='operation_ledger'"
            ).fetchall()
            if triggers:
                raise SQLiteMonotonicReferenceOperationLedgerError(
                    "unexpected ledger trigger"
                )
            objects = conn.execute(
                "SELECT type, name FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
            ).fetchall()
            if [(row["type"], row["name"]) for row in objects] != [
                ("table", "operation_ledger")
            ]:
                raise SQLiteMonotonicReferenceOperationLedgerError(
                    "unexpected ledger schema object"
                )
            indexes = conn.execute(
                "PRAGMA index_list(operation_ledger)"
            ).fetchall()
            if any(row["origin"] != "pk" for row in indexes):
                raise SQLiteMonotonicReferenceOperationLedgerError(
                    "unexpected ledger index"
                )

    def put(self, request: ReferenceOperationRequest,
            response: ReferenceOperationStatusResponse) -> ReferenceOperationStatusResponse:
        """Persist a local observation without claiming provider authentication."""
        return self._put(request, response, verification_json=None)

    def _put(self, request: ReferenceOperationRequest,
             response: ReferenceOperationStatusResponse,
             verification_json: str | None) -> ReferenceOperationStatusResponse:
        """Atomically persist response and optional signed verification envelope."""
        validate_operation_status_response(response, request)
        request_json = canonical_json(_request_dict(request))
        response_json = _response_payload(response)
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT request_digest, request_json, response_json, verification_json, "
                    "verification_history_json FROM operation_ledger WHERE operation_id=?",
                    (request.operation_id,),
                ).fetchone()
                if row is None:
                    history = []
                    if verification_json is not None:
                        history.append({"response": json.loads(response_json),
                                        "signature_envelope": _decode_json(verification_json)})
                    conn.execute(
                        "INSERT INTO operation_ledger VALUES (?, ?, ?, ?, ?, ?)",
                        (request.operation_id, request.request_digest, request_json,
                         response_json, verification_json, canonical_json(history)),
                    )
                else:
                    if row["request_digest"] != request.request_digest or row["request_json"] != request_json:
                        raise ReferenceConflict("operation ID is already bound to a different request")
                    previous = validate_operation_status_response(
                        _decode_response(row["response_json"]), request
                    )
                    history = _decode_json_list(row["verification_history_json"])
                    if previous == response:
                        # Replaying the exact already-retained signed observation is
                        # idempotent; do not duplicate it in the append-ordered history.
                        if verification_json is not None and verification_json != row["verification_json"]:
                            history.append({"response": json.loads(response_json),
                                            "signature_envelope": _decode_json(verification_json)})
                            conn.execute(
                                "UPDATE operation_ledger SET verification_json=?, verification_history_json=? WHERE operation_id=?",
                                (verification_json, canonical_json(history), request.operation_id),
                            )
                        conn.execute("COMMIT")
                        return previous
                    if previous.status in {ReferenceOperationStatus.COMMITTED, ReferenceOperationStatus.CONFLICT}:
                        raise ReferenceConflict("terminal operation status cannot be replaced")
                    if (
                        previous.status is ReferenceOperationStatus.UNKNOWN
                        and response.status is ReferenceOperationStatus.NOT_SUBMITTED
                    ):
                        raise ReferenceConflict(
                            "unknown operation status cannot regress to not-submitted"
                        )
                    if verification_json is not None:
                        history.append({"response": json.loads(response_json),
                                        "signature_envelope": _decode_json(verification_json)})
                    conn.execute(
                        "UPDATE operation_ledger SET response_json=?, verification_json=?, verification_history_json=? "
                        "WHERE operation_id=?",
                        (response_json, verification_json, canonical_json(history), request.operation_id),
                    )
                conn.execute("COMMIT")
                return response
        except ReferenceConflict:
            raise
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SQLiteMonotonicReferenceOperationLedgerError("ledger write failed") from exc

    def put_verified_response(
        self,
        request: ReferenceOperationRequest,
        response: ReferenceOperationStatusResponse,
        signature_envelope: dict[str, str],
        *,
        expected_nonce: str,
        trusted_provider_public_key_b64: str,
        expected_provider_key_id: str,
        now,
        max_validity_seconds: int = 60,
    ) -> ReferenceOperationStatusResponse:
        """Verify provider signature/freshness and request binding before persistence.

        The trusted key must come from an independently managed trust source.
        The caller remains responsible for unpredictable, single-use nonces and
        for authenticating the transport. This local ledger is not the provider.
        """
        verified = verify_reference_operation_status_response(
            response,
            request,
            signature_envelope,
            expected_nonce=expected_nonce,
            trusted_provider_public_key_b64=trusted_provider_public_key_b64,
            expected_provider_key_id=expected_provider_key_id,
            now=now,
            max_validity_seconds=max_validity_seconds,
        )
        verification_json = canonical_json(signature_envelope)
        return self._put(request, verified, verification_json)

    def get_verification_envelope(self, request: ReferenceOperationRequest) -> dict | None:
        """Return retained signature bytes for independent caller re-verification."""
        if not isinstance(request, ReferenceOperationRequest):
            raise ReferenceRejected("operation request has an unsupported shape")
        try:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT request_digest, request_json, response_json, verification_json, "
                    "verification_history_json FROM operation_ledger WHERE operation_id=?",
                    (request.operation_id,),
                ).fetchone()
                if row is None:
                    return None
                _validate_row_evidence(row, request)
                if row["verification_json"] is None:
                    return None
                value = _decode_json(row["verification_json"])
                if set(value) != {
                    "schema_version", "domain", "algorithm", "key_id",
                    "key_fingerprint", "message_b64", "signature_b64",
                } or any(not isinstance(item, str) for item in value.values()):
                    raise ValueError("invalid retained signature envelope")
                return value
        except ReferenceConflict:
            raise
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SQLiteMonotonicReferenceOperationLedgerError(
                "ledger verification evidence read failed"
            ) from exc

    def get_verification_history(self, request: ReferenceOperationRequest) -> list[dict]:
        """Return retained signed status observations in append order."""
        if not isinstance(request, ReferenceOperationRequest):
            raise ReferenceRejected("operation request has an unsupported shape")
        try:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT request_digest, request_json, response_json, "
                    "verification_json, verification_history_json "
                    "FROM operation_ledger WHERE operation_id=?",
                    (request.operation_id,),
                ).fetchone()
                if row is None:
                    return []
                return _validate_row_evidence(row, request)
        except ReferenceConflict:
            raise
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SQLiteMonotonicReferenceOperationLedgerError(
                "ledger verification history read failed"
            ) from exc

    def export_verification_history_chain(self, request: ReferenceOperationRequest) -> dict:
        """Export a deterministic local chain over the validated retained history.

        The returned head is only a candidate for caller-managed external
        pinning. Rebuilding this export from an incomplete SQLite history
        cannot detect omissions unless the caller compares it with a head
        retained independently of this database.
        """
        history = self.get_verification_history(request)
        chain = build_retained_history_chain(history)
        return {
            "schema_version": "0.1",
            "repository_instance_id": request.repository_instance_id,
            "operation_id": request.operation_id,
            "request_digest": request.request_digest,
            "chain": chain,
            "head_digest": retained_history_chain_head(chain),
        }

    def get(self, request: ReferenceOperationRequest) -> ReferenceOperationStatusResponse | None:
        """Return a locally recorded observation, never an authoritative remote status."""
        if not isinstance(request, ReferenceOperationRequest):
            raise ReferenceRejected("operation request has an unsupported shape")
        try:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT request_digest, request_json, response_json, verification_json, "
                    "verification_history_json FROM operation_ledger WHERE operation_id=?",
                    (request.operation_id,),
                ).fetchone()
                if row is None:
                    return None
                _validate_row_evidence(row, request)
                response = _decode_response(row["response_json"])
                return validate_operation_status_response(response, request)
        except ReferenceConflict:
            raise
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SQLiteMonotonicReferenceOperationLedgerError("ledger read failed") from exc
