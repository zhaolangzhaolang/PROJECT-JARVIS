"""Pure planning for an independently retained recovery-plan lifecycle head.

No provider, network, credentials, nonce store, or SQLite write is used here.
The supplied reference must come from a fresh authenticated independent read.
"""
from __future__ import annotations

from dataclasses import dataclass

from jarvis_core.monotonic_reference import (
    MonotonicReference, ReferenceConflict, ReferenceOperationRequest,
    build_compare_and_swap_request, build_enrollment_request,
)
from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.retained_history_chain import (
    RetainedHistoryChainError, retained_history_chain_head,
    verify_retained_history_chain,
)


def recovery_plan_lifecycle_scope_id(plan_digest: str) -> str:
    """Derive a stable, plan-specific namespace for an external lifecycle pin."""
    if not isinstance(plan_digest, str) or len(plan_digest) != 71 or not plan_digest.startswith("sha256:"):
        raise ValueError("plan_digest must be a SHA-256 digest")
    if any(char not in "0123456789abcdef" for char in plan_digest[7:]):
        raise ValueError("plan_digest must be a SHA-256 digest")
    body = {"schema_version": "0.1", "plan_digest": plan_digest}
    return "jarvis-recovery-plan-lifecycle:" + sha256_digest(canonical_json(body).encode("utf-8"))


@dataclass(frozen=True)
class RecoveryPlanLifecyclePinPlan:
    expected_reference: MonotonicReference | None
    replacement_reference: MonotonicReference
    operation_request: ReferenceOperationRequest


def plan_recovery_plan_lifecycle_pin_advance(
    reference: MonotonicReference | None,
    chain_export: dict,
    *,
    operation_id: str,
    key_id: str | None = None,
    key_fingerprint: str | None = None,
) -> RecoveryPlanLifecyclePinPlan | None:
    """Plan initial enrollment or CAS advancement for a verified lifecycle chain.

    reference=None means the caller has authenticated an explicit absence
    response; it must not represent a failed or unavailable provider read.
    """
    if not isinstance(chain_export, dict) or set(chain_export) != {
        "schema_version", "plan_digest", "lifecycle_id", "state",
        "state_version", "registered_at", "updated_at", "chain", "head_digest",
    }:
        raise ReferenceConflict("lifecycle chain export has invalid fields")
    if chain_export["schema_version"] != "0.1":
        raise ReferenceConflict("unsupported lifecycle chain export version")
    scope_id = recovery_plan_lifecycle_scope_id(chain_export["plan_digest"])
    if not isinstance(chain_export["lifecycle_id"], str) or not chain_export["lifecycle_id"]:
        raise ReferenceConflict("lifecycle ID is invalid")
    if chain_export["state"] not in {"registered", "consumed", "invalidated"}:
        raise ReferenceConflict("lifecycle state is invalid")
    if type(chain_export["state_version"]) is not int or chain_export["state_version"] not in (1, 2):
        raise ReferenceConflict("lifecycle state version is invalid")
    if not isinstance(chain_export["registered_at"], str) or not isinstance(chain_export["updated_at"], str):
        raise ReferenceConflict("lifecycle timestamps are invalid")
    if (chain_export["state"] == "registered") != (chain_export["state_version"] == 1):
        raise ReferenceConflict("lifecycle snapshot is inconsistent")

    chain = chain_export["chain"]
    try:
        verify_retained_history_chain(chain)
        head = retained_history_chain_head(chain)
    except RetainedHistoryChainError as exc:
        raise ReferenceConflict("lifecycle event chain failed validation") from exc
    if not chain or chain_export["head_digest"] != head:
        raise ReferenceConflict("lifecycle chain head is invalid")
    last = chain[-1]["payload"]
    if (
        last.get("plan_digest") != chain_export["plan_digest"]
        or last.get("lifecycle_id") != chain_export["lifecycle_id"]
        or last.get("state_version") != chain_export["state_version"]
        or last.get("event_type") != chain_export["state"]
        or last.get("occurred_at") != chain_export["updated_at"]
    ):
        raise ReferenceConflict("lifecycle chain does not match its state snapshot")

    if reference is None:
        if key_id is None or not isinstance(key_id, str) or not key_id.strip():
            raise ReferenceConflict("initial enrollment requires an explicit key ID")
        if key_fingerprint is None or not isinstance(key_fingerprint, str) or not key_fingerprint.strip():
            raise ReferenceConflict("initial enrollment requires a key fingerprint")
        replacement = MonotonicReference(
            repository_instance_id=scope_id, generation=1,
            head_sequence=len(chain), head_digest=head,
            key_id=key_id, key_fingerprint=key_fingerprint,
        )
        request = build_enrollment_request(replacement, operation_id=operation_id)
        return RecoveryPlanLifecyclePinPlan(None, replacement, request)

    if not isinstance(reference, MonotonicReference):
        raise ReferenceConflict("external lifecycle reference has an unsupported shape")
    if reference.repository_instance_id != scope_id:
        raise ReferenceConflict("external reference belongs to another lifecycle")
    if reference.head_sequence > len(chain):
        raise ReferenceConflict("local lifecycle history is behind the external pin")
    if reference.head_sequence == 0:
        if reference.head_digest is not None:
            raise ReferenceConflict("empty external position has a non-empty digest")
    elif chain[reference.head_sequence - 1]["entry_digest"] != reference.head_digest:
        raise ReferenceConflict("local lifecycle history does not extend the external pin")
    if not reference.key_id or not reference.key_fingerprint:
        raise ReferenceConflict("external reference key identity is invalid")
    if len(chain) == reference.head_sequence:
        if reference.head_digest != head:
            raise ReferenceConflict("lifecycle head mismatch")
        return None

    replacement = MonotonicReference(
        repository_instance_id=scope_id,
        generation=reference.generation + 1,
        head_sequence=len(chain), head_digest=head,
        key_id=reference.key_id, key_fingerprint=reference.key_fingerprint,
        record_version=reference.record_version,
    )
    request = build_compare_and_swap_request(reference, replacement, operation_id=operation_id)
    return RecoveryPlanLifecyclePinPlan(reference, replacement, request)
