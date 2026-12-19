"""Core-owned coordinator for conservative receipt-verification recovery.

This coordinator never redispatches work or changes task execution state.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from jarvis_core.receipt_bridge import CoreReceiptVerificationBridge, ReceiptBridgeError
from jarvis_core.sqlite_store import SQLiteTaskRepository, StorageError


class RecoveryCoordinatorError(RuntimeError):
    """Stable fail-closed recovery scan/coordinator error."""


@dataclass(frozen=True)
class QuarantinedInvocation:
    invocation_id: str
    ack_status: str | None
    result_status: str | None
    reason: str


@dataclass(frozen=True)
class DeferredInvocation:
    invocation_id: str
    error_code: str


@dataclass(frozen=True)
class RecoveryBatchReport:
    scanned_count: int
    verified_invocation_ids: tuple[str, ...]
    already_verified_invocation_ids: tuple[str, ...]
    quarantined_invocations: tuple[QuarantinedInvocation, ...]
    deferred_invocations: tuple[DeferredInvocation, ...]


class CoreRecoveryCoordinator:
    """Explicit, bounded recovery entry point owned by trusted Core code.

    The repository scan is fail-closed. Individual eligible invocation failures
    are deferred so later independent pairs can still be checked.
    """

    def __init__(
        self,
        repository: SQLiteTaskRepository,
        bridge: CoreReceiptVerificationBridge,
    ) -> None:
        if not callable(getattr(repository, "list_execution_reconciliation", None)):
            raise RecoveryCoordinatorError("RECOVERY_REPOSITORY_INVALID")
        if not callable(getattr(bridge, "resume_verification", None)):
            raise RecoveryCoordinatorError("RECOVERY_BRIDGE_INVALID")
        if getattr(bridge, "_repository", repository) is not repository:
            raise RecoveryCoordinatorError("RECOVERY_REPOSITORY_IDENTITY_MISMATCH")
        self._repository = repository
        self._bridge = bridge

    def recover_pending_verifications(self, *, limit: int = 256) -> RecoveryBatchReport:
        if type(limit) is not int or not 1 <= limit <= 1024:
            raise RecoveryCoordinatorError("RECOVERY_LIMIT_INVALID")
        try:
            rows = self._repository.list_execution_reconciliation(limit=limit)
        except StorageError as exc:
            raise RecoveryCoordinatorError("RECOVERY_SCAN_FAILED") from exc
        except Exception as exc:
            raise RecoveryCoordinatorError("RECOVERY_SCAN_FAILED") from exc
        if not isinstance(rows, list) or len(rows) > limit:
            raise RecoveryCoordinatorError("RECOVERY_SCAN_RESULT_INVALID")

        verified: list[str] = []
        already_verified: list[str] = []
        quarantined: list[QuarantinedInvocation] = []
        deferred: list[DeferredInvocation] = []
        seen: set[str] = set()

        for row in rows:
            if not isinstance(row, Mapping):
                raise RecoveryCoordinatorError("RECOVERY_SCAN_ROW_INVALID")
            invocation_id = row.get("invocation_id")
            if not isinstance(invocation_id, str) or not invocation_id or invocation_id in seen:
                raise RecoveryCoordinatorError("RECOVERY_SCAN_ID_INVALID")
            seen.add(invocation_id)
            ack_status = row.get("ack_verification_status")
            result_status = row.get("result_verification_status")
            ack_id = row.get("ack_receipt_id")
            result_id = row.get("result_receipt_id")

            if ack_id and result_id and ack_status == result_status == "verified":
                already_verified.append(invocation_id)
                continue
            if ack_id and result_id and ack_status == result_status == "received":
                try:
                    self._bridge.resume_verification(invocation_id=invocation_id)
                    verified.append(invocation_id)
                except ReceiptBridgeError as exc:
                    code = str(exc).split(":", 1)[0].strip()
                    deferred.append(DeferredInvocation(invocation_id, code or "RECEIPT_BRIDGE_ERROR"))
                except StorageError as exc:
                    deferred.append(DeferredInvocation(invocation_id, exc.code))
                except Exception:
                    deferred.append(DeferredInvocation(invocation_id, "RECOVERY_UNEXPECTED_ERROR"))
                continue

            reason = self._quarantine_reason(
                ack_id=ack_id, result_id=result_id,
                ack_status=ack_status, result_status=result_status,
                outbox_status=row.get("outbox_status"),
            )
            quarantined.append(QuarantinedInvocation(
                invocation_id=invocation_id,
                ack_status=ack_status if isinstance(ack_status, str) else None,
                result_status=result_status if isinstance(result_status, str) else None,
                reason=reason,
            ))

        return RecoveryBatchReport(
            scanned_count=len(rows),
            verified_invocation_ids=tuple(verified),
            already_verified_invocation_ids=tuple(already_verified),
            quarantined_invocations=tuple(quarantined),
            deferred_invocations=tuple(deferred),
        )

    @staticmethod
    def _quarantine_reason(
        *, ack_id: Any, result_id: Any, ack_status: Any, result_status: Any,
        outbox_status: Any = None,
    ) -> str:
        if not ack_id and not result_id:
            if outbox_status in {"claimed", "delivered", "unknown"}:
                return "DISPATCH_OUTCOME_UNKNOWN"
            return "NO_RECEIPTS"
        if ack_id and not result_id:
            return "RESULT_MISSING"
        if result_id and not ack_id:
            return "ACK_MISSING"
        if ack_status == "unknown" or result_status == "unknown":
            return "UNKNOWN_EVIDENCE"
        if ack_status == "rejected" or result_status == "rejected":
            return "REJECTED_EVIDENCE"
        if ack_status != result_status:
            return "RECEIPT_STATUS_MISMATCH"
        return "RECEIPT_PAIR_NOT_RESUMABLE"
