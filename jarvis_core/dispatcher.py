"""Core-owned, capability-gated dispatcher boundary.

The dispatcher prepares only an already approved immutable action and atomically
claims its exact outbox item. It does not launch a process or execute a skill.
"""
from __future__ import annotations

from dataclasses import dataclass
import secrets
from types import MappingProxyType
from typing import Any, Callable, Mapping

from jarvis_core.sqlite_store import SQLiteTaskRepository, StorageError, utc_now
from jarvis_core.task_coordinator import CoordinatedTaskClaim, TaskCoordinator


def _freeze(value: Any) -> Any:
    """Recursively freeze the JSON-shaped invocation envelope."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze(item) for item in value)
    return value


class CoreDispatcherError(RuntimeError):
    """Stable fail-closed dispatcher error."""


@dataclass(frozen=True)
class DispatchEnvelope:
    """Minimum immutable request envelope returned after a successful claim."""

    outbox_id: str
    invocation_id: str
    claim_token: str
    request: Mapping[str, Any]


class CoreDispatcher:
    """Bridge an authorized coordinator claim to the one-time outbox gate."""

    def __init__(
        self,
        repository: SQLiteTaskRepository,
        coordinator: TaskCoordinator,
        *,
        clock: Callable[[], str] = utc_now,
    ) -> None:
        if not isinstance(repository, SQLiteTaskRepository):
            raise CoreDispatcherError("DISPATCHER_REPOSITORY_INVALID")
        if not isinstance(coordinator, TaskCoordinator):
            raise CoreDispatcherError("DISPATCHER_COORDINATOR_INVALID")
        if not coordinator.owns_repository(repository):
            raise CoreDispatcherError("DISPATCHER_REPOSITORY_COORDINATOR_MISMATCH")
        if not callable(clock):
            raise CoreDispatcherError("DISPATCHER_CLOCK_INVALID")
        self._repository = repository
        self._coordinator = coordinator
        self._clock = clock

    def prepare_and_claim(
        self,
        *,
        coordinator_claim: CoordinatedTaskClaim,
        approval_id: str,
        invocation: Mapping[str, Any],
        outbox_id: str,
        consume_audit: Mapping[str, Any],
        capability_id: str,
        capability_audit: Mapping[str, Any],
    ) -> DispatchEnvelope:
        """Consume approval, issue ephemeral capability, and claim exact outbox.

        The SQLite repository validates invocation identity and input against the
        approved snapshot, checks the coordinator's task version inside the
        prepare transaction, and revalidates Registry + session grants inside the
        subsequent capability-redemption/claim transaction.
        """
        if (not isinstance(coordinator_claim, CoordinatedTaskClaim)
                or not self._coordinator.validate_active_claim(coordinator_claim)):
            raise CoreDispatcherError("DISPATCHER_COORDINATOR_CLAIM_INVALID")
        if not isinstance(invocation, Mapping):
            raise CoreDispatcherError("DISPATCHER_INVOCATION_INVALID")
        if (invocation.get("task_id") != coordinator_claim.task_id
                or invocation.get("step_id") != coordinator_claim.step_id):
            raise CoreDispatcherError("DISPATCHER_CLAIM_BINDING_MISMATCH")
        for name, value in (
            ("approval_id", approval_id), ("outbox_id", outbox_id),
            ("capability_id", capability_id),
        ):
            if not isinstance(value, str) or not value:
                raise CoreDispatcherError("DISPATCHER_" + name.upper() + "_INVALID")
        if not isinstance(consume_audit, Mapping) or not isinstance(capability_audit, Mapping):
            raise CoreDispatcherError("DISPATCHER_AUDIT_INVALID")

        try:
            bundle = self._repository.consume_approval_and_prepare_invocation(
                approval_id=approval_id,
                invocation=invocation,
                outbox_id=outbox_id,
                now=self._clock(),
                consume_audit=consume_audit,
                capability_id=capability_id,
                capability_audit=capability_audit,
                expected_task_version=coordinator_claim.running_version,
            )
            if not isinstance(bundle, Mapping) or not isinstance(bundle.get("capability_token"), str):
                raise CoreDispatcherError("DISPATCHER_CAPABILITY_NOT_ISSUED")
            claim_token = secrets.token_urlsafe(32)
            claimed = self._repository.claim_next_outbox(
                claim_token=claim_token,
                now=self._clock(),
                capability_token=bundle["capability_token"],
                outbox_id=outbox_id,
            )
            if claimed is None:
                raise CoreDispatcherError("DISPATCHER_OUTBOX_NOT_CLAIMABLE")
            if (claimed.get("outbox_id") != outbox_id
                    or claimed.get("request", {}).get("task_id") != coordinator_claim.task_id
                    or claimed.get("request", {}).get("step_id") != coordinator_claim.step_id):
                raise CoreDispatcherError("DISPATCHER_CLAIM_RESULT_MISMATCH")
            return DispatchEnvelope(
                outbox_id=claimed["outbox_id"],
                invocation_id=claimed["invocation_id"],
                claim_token=claimed["claim_token"],
                request=_freeze(claimed["request"]),
            )
        except StorageError as exc:
            raise CoreDispatcherError("DISPATCHER_DURABLE_GATE_REJECTED") from exc
