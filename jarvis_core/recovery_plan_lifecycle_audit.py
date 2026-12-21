"""Read-only reconciliation of local recovery lifecycle history and external pins.

This module classifies consistency only. It does not authenticate a supplied
provider record, fetch remote state, write stores, or authorize lifecycle work.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from jarvis_core.monotonic_reference import MonotonicReference
from jarvis_core.recovery_plan_lifecycle_pin import recovery_plan_lifecycle_scope_id\nfrom jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.retained_history_chain import (
    RetainedHistoryChainError, retained_history_chain_head,
    verify_retained_history_chain,
)


class LifecyclePinAuditDisposition(str, Enum):
    UNPINNED_ABSENCE_CONFIRMED = "unpinned_absence_confirmed"
    PIN_MATCHES_LOCAL_HEAD = "pin_matches_local_head"
    LOCAL_HISTORY_AHEAD = "local_history_ahead"
    LOCAL_HISTORY_BEHIND_PIN = "local_history_behind_pin"
    HISTORY_FORK_OR_REWRITE = "history_fork_or_rewrite"
    SCOPE_MISMATCH = "scope_mismatch"
    INVALID_LOCAL_EXPORT = "invalid_local_export"
    ABSENCE_NOT_AUTHENTICATED = "absence_not_authenticated"


@dataclass(frozen=True)
class LifecyclePinAuditReport:
    disposition: LifecyclePinAuditDisposition
    plan_digest: str | None
    local_sequence: int | None
    pinned_sequence: int | None
    local_head_digest: str | None
    pinned_head_digest: str | None
    requires_pin_advance: bool
    detail: str


def _validate_export(export: dict) -> tuple[str, str, int, str]:
    required = {
        "schema_version", "plan_digest", "lifecycle_id", "state",
        "state_version", "registered_at", "updated_at", "chain", "head_digest",
    }
    if not isinstance(export, dict) or set(export) != required or export["schema_version"] != "0.1":
        raise ValueError("lifecycle export schema is invalid")
    plan_digest = export["plan_digest"]
    lifecycle_id = export["lifecycle_id"]
    if not isinstance(plan_digest, str) or len(plan_digest) != 71 or not plan_digest.startswith("sha256:"):
        raise ValueError("plan digest is invalid")
    if any(c not in "0123456789abcdef" for c in plan_digest[7:]):
        raise ValueError("plan digest is invalid")
    if not isinstance(lifecycle_id, str) or not lifecycle_id:
        raise ValueError("lifecycle ID is invalid")
    chain = export["chain"]
    verify_retained_history_chain(chain)
    if not chain or export["head_digest"] != retained_history_chain_head(chain):
        raise ValueError("lifecycle chain head is invalid")
    if len(chain) not in (1, 2):
        raise ValueError("unsupported lifecycle event count")
    previous_event_digest = None
    for sequence, entry in enumerate(chain, start=1):
        event = entry["payload"]
        if not isinstance(event, dict) or set(event) != {
            "lifecycle_id", "sequence", "previous_event_digest", "event_type",
            "plan_digest", "state_version", "occurred_at",
        }:
            raise ValueError("lifecycle event fields are invalid")
        if (
            event["lifecycle_id"] != lifecycle_id
            or event["plan_digest"] != plan_digest
            or type(event["sequence"]) is not int or event["sequence"] != sequence
            or type(event["state_version"]) is not int or event["state_version"] != sequence
            or event["previous_event_digest"] != previous_event_digest
        ):
            raise ValueError("lifecycle event sequence or identity is invalid")
        if sequence == 1 and event["event_type"] != "registered":
            raise ValueError("lifecycle history does not begin with registration")
        if sequence == 2 and event["event_type"] not in {"consumed", "invalidated"}:
            raise ValueError("lifecycle terminal event is invalid")
        timestamp = event["occurred_at"]
        if not isinstance(timestamp, str):
            raise ValueError("lifecycle event timestamp is invalid")
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("lifecycle event timestamp must include timezone")
        previous_event_digest = sha256_digest(canonical_json(event).encode("utf-8"))
    if (
        export["state"] != chain[-1]["payload"]["event_type"]
        or export["state_version"] != len(chain)
        or export["updated_at"] != chain[-1]["payload"]["occurred_at"]
        or export["registered_at"] != chain[0]["payload"]["occurred_at"]
        or export["state"] not in {"registered", "consumed", "invalidated"}
    ):
        raise ValueError("lifecycle state snapshot does not match event history")
    if type(export["state_version"]) is not int:
        raise ValueError("lifecycle state version is invalid")
    return plan_digest, lifecycle_id, len(chain), export["head_digest"]


def audit_recovery_plan_lifecycle_pin(
    reference: MonotonicReference | None,
    chain_export: dict,
    *,
    absence_authenticated: bool = False,
) -> LifecyclePinAuditReport:
    """Classify local lifecycle history against an independently obtained pin.

    A missing reference is not evidence of absence unless the caller explicitly
    attests that a signed/authenticated absence response was verified.
    """
    try:
        plan_digest, _, local_sequence, local_head = _validate_export(chain_export)
    except (ValueError, TypeError, KeyError, RetainedHistoryChainError) as exc:
        return LifecyclePinAuditReport(
            LifecyclePinAuditDisposition.INVALID_LOCAL_EXPORT, None, None,
            None, None, None, False, str(exc),
        )

    if reference is None:
        disposition = (
            LifecyclePinAuditDisposition.UNPINNED_ABSENCE_CONFIRMED
            if absence_authenticated
            else LifecyclePinAuditDisposition.ABSENCE_NOT_AUTHENTICATED
        )
        return LifecyclePinAuditReport(
            disposition, plan_digest, local_sequence, None, local_head,
            None, absence_authenticated,
            "authenticated absence permits explicit enrollment planning"
            if absence_authenticated else "missing reference is not proof of absence",
        )
    if not isinstance(reference, MonotonicReference):
        return LifecyclePinAuditReport(
            LifecyclePinAuditDisposition.INVALID_LOCAL_EXPORT, plan_digest,
            local_sequence, None, local_head, None, False,
            "external reference has an unsupported shape",
        )
    expected_scope = recovery_plan_lifecycle_scope_id(plan_digest)
    if reference.repository_instance_id != expected_scope:
        return LifecyclePinAuditReport(
            LifecyclePinAuditDisposition.SCOPE_MISMATCH, plan_digest,
            local_sequence, reference.head_sequence, local_head,
            reference.head_digest, False, "external pin belongs to another lifecycle",
        )
    if reference.head_sequence > local_sequence:
        return LifecyclePinAuditReport(
            LifecyclePinAuditDisposition.LOCAL_HISTORY_BEHIND_PIN, plan_digest,
            local_sequence, reference.head_sequence, local_head,
            reference.head_digest, False,
            "external pin is ahead of retained local history; possible truncation or rollback",
        )
    if reference.head_sequence < 1:
        return LifecyclePinAuditReport(
            LifecyclePinAuditDisposition.HISTORY_FORK_OR_REWRITE, plan_digest,
            local_sequence, reference.head_sequence, local_head,
            reference.head_digest, False, "lifecycle pin must include the registration event",
        )
    expected_prefix_digest = chain_export["chain"][reference.head_sequence - 1]["entry_digest"]
    if expected_prefix_digest != reference.head_digest:
        return LifecyclePinAuditReport(
            LifecyclePinAuditDisposition.HISTORY_FORK_OR_REWRITE, plan_digest,
            local_sequence, reference.head_sequence, local_head,
            reference.head_digest, False,
            "local history does not extend the independently pinned prefix",
        )
    if reference.head_sequence == local_sequence:
        return LifecyclePinAuditReport(
            LifecyclePinAuditDisposition.PIN_MATCHES_LOCAL_HEAD, plan_digest,
            local_sequence, reference.head_sequence, local_head,
            reference.head_digest, False, "external pin matches local lifecycle head",
        )
    return LifecyclePinAuditReport(
        LifecyclePinAuditDisposition.LOCAL_HISTORY_AHEAD, plan_digest,
        local_sequence, reference.head_sequence, local_head,
        reference.head_digest, True,
        "local lifecycle history extends the pin; a separately authorized CAS may be planned",
    )
