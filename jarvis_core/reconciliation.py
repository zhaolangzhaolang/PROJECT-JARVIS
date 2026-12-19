"""Read-only reconciliation of durable invocation, outbox and worker receipt state.

This layer classifies evidence only. It never retries, changes durable state, or
claims that a missing receipt proves a worker did not execute.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol


class ReconciliationError(RuntimeError):
    """Stable fail-closed reconciliation error."""


class _ReconciliationRepository(Protocol):
    def list_execution_reconciliation(
        self, *, limit: int = 256, invocation_id: str | None = None,
    ) -> list[dict[str, Any]]: ...


class ExecutionOutcomeReconciler:
    """Produce conservative, read-only outcome snapshots from Core persistence."""

    def __init__(self, repository: _ReconciliationRepository) -> None:
        if not callable(getattr(repository, "list_execution_reconciliation", None)):
            raise ReconciliationError("RECONCILIATION_REPOSITORY_INVALID")
        self._repository = repository

    def snapshot(
        self, *, limit: int = 256, invocation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        try:
            rows = self._repository.list_execution_reconciliation(
                limit=limit, invocation_id=invocation_id,
            )
        except Exception as exc:
            raise ReconciliationError("RECONCILIATION_READ_FAILED") from exc
        if not isinstance(rows, list):
            raise ReconciliationError("RECONCILIATION_ROWS_INVALID")
        return [self._classify(row) for row in rows]

    @staticmethod
    def _classify(row: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(row, Mapping):
            raise ReconciliationError("RECONCILIATION_ROW_INVALID")
        required = {
            "invocation_id", "invocation_status", "outbox_status",
            "ack_verification_status", "result_verification_status",
        }
        if not required.issubset(row):
            raise ReconciliationError("RECONCILIATION_ROW_SCHEMA_INVALID")

        invocation_status = row["invocation_status"]
        outbox_status = row["outbox_status"]
        ack = row["ack_verification_status"]
        result = row["result_verification_status"]

        if ack == "rejected" or result == "rejected":
            outcome = "rejected"
        elif ack == "unknown" or result == "unknown":
            outcome = "unknown"
        elif ack == "verified" and result == "verified":
            outcome = "verified_dry_run_not_executed"
        elif result == "received" and ack in {"received", "verified"}:
            outcome = "result_pending_verification"
        elif result is not None and ack is None:
            outcome = "manual_review_required"
        elif ack in {"received", "verified"} and result is None:
            outcome = "ack_received_result_missing"
        elif invocation_status in {"unknown", "interrupted"} or outbox_status == "unknown":
            outcome = "unknown"
        elif (outbox_status in {"claimed", "delivered"}
              or invocation_status in {"dispatching", "accepted", "running", "cancel_requested"}):
            outcome = "dispatch_outcome_unknown"
        elif (outbox_status == "pending" and invocation_status == "prepared"
              and ack is None and result is None):
            outcome = "not_dispatched"
        else:
            outcome = "manual_review_required"

        return {
            **dict(row),
            "outcome_state": outcome,
            "automatic_retry_allowed": False,
            "state_mutated": False,
        }
