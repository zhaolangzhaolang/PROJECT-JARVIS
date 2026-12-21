"""Pure planning for advancing an external pin of a retained-history chain.

This module never contacts a provider or writes local/remote state. The caller
must supply a fresh, independently authenticated monotonic-reference record,
persist/reuse the same operation ID for retries, and execute the returned CAS
request through an independently trusted provider.
"""
from __future__ import annotations

from dataclasses import dataclass

from jarvis_core.provenance import canonical_json, sha256_digest

from jarvis_core.monotonic_reference import (
    MonotonicReference,
    ReferenceConflict,
    ReferenceOperationRequest,
    build_compare_and_swap_request,
)
from jarvis_core.retained_history_chain import (
    RetainedHistoryChainError,
    retained_history_chain_head,
    verify_retained_history_chain,
)


def retained_history_reference_scope_id(
    repository_instance_id: str, operation_id: str,
) -> str:
    """Derive a dedicated external-reference namespace for one operation history.

    A repository may retain many operation histories. Each needs its own
    monotonic reference record; sharing one record would make independent
    per-operation chain sequences collide.
    """
    if not isinstance(repository_instance_id, str) or not repository_instance_id.strip():
        raise ValueError("repository_instance_id must be non-empty")
    if not isinstance(operation_id, str) or not operation_id.strip():
        raise ValueError("operation_id must be non-empty")
    statement = {
        "schema_version": "0.1",
        "repository_instance_id": repository_instance_id,
        "operation_id": operation_id,
    }
    digest = sha256_digest(canonical_json(statement).encode("utf-8"))
    return "jarvis-retained-history:" + digest



@dataclass(frozen=True)
class RetainedHistoryPinPlan:
    """A validated expected/replacement pair for one external CAS operation."""

    expected_reference: MonotonicReference
    replacement_reference: MonotonicReference
    operation_request: ReferenceOperationRequest


def plan_retained_history_pin_advance(
    reference: MonotonicReference,
    chain_export: dict,
    *,
    operation_id: str,
) -> RetainedHistoryPinPlan | None:
    """Plan an external CAS only when the exported chain extends the pin.

    Returns None when local and external heads already match. Raises
    ReferenceConflict for a stale, forked, truncated, or scope-mismatched
    export. Structural validation is local only; it does not authenticate the
    supplied reference or prove its freshness.
    """
    if not isinstance(reference, MonotonicReference):
        raise ReferenceConflict("external reference has an unsupported shape")
    if not isinstance(chain_export, dict) or set(chain_export) != {
        "schema_version", "repository_instance_id", "operation_id",
        "request_digest", "chain", "head_digest",
    }:
        raise ReferenceConflict("retained-history chain export has invalid fields")
    if chain_export["schema_version"] != "0.1":
        raise ReferenceConflict("unsupported retained-history chain export version")
    if not isinstance(chain_export["repository_instance_id"], str) or not chain_export["repository_instance_id"].strip():
        raise ReferenceConflict("retained-history export repository ID is invalid")
    if not isinstance(chain_export["operation_id"], str) or not chain_export["operation_id"].strip():
        raise ReferenceConflict("retained-history export operation ID is invalid")
    expected_scope_id = retained_history_reference_scope_id(
        chain_export["repository_instance_id"], chain_export["operation_id"],
    )
    if reference.repository_instance_id != expected_scope_id:
        raise ReferenceConflict("external reference is not scoped to this operation history")
    request_digest = chain_export["request_digest"]
    if not isinstance(request_digest, str) or len(request_digest) != 71 or not request_digest.startswith("sha256:") or any(
        char not in "0123456789abcdef" for char in request_digest[7:]
    ):
        raise ReferenceConflict("retained-history export request digest is invalid")

    chain = chain_export["chain"]
    try:
        verify_retained_history_chain(chain)
        calculated_head = retained_history_chain_head(chain)
    except RetainedHistoryChainError as exc:
        raise ReferenceConflict("retained-history chain failed validation") from exc
    if chain_export["head_digest"] != calculated_head:
        raise ReferenceConflict("retained-history export head does not match its chain")

    if reference.head_sequence > len(chain):
        raise ReferenceConflict("local retained history is behind the external pin")
    if reference.head_sequence == 0:
        if reference.head_digest is not None:
            raise ReferenceConflict("generation-zero chain position must have an empty head")
    elif chain[reference.head_sequence - 1]["entry_digest"] != reference.head_digest:
        raise ReferenceConflict("local retained history does not extend the external pin")

    if len(chain) == reference.head_sequence:
        if calculated_head != reference.head_digest:
            raise ReferenceConflict("retained-history head mismatch")
        return None

    replacement = MonotonicReference(
        repository_instance_id=reference.repository_instance_id,
        generation=reference.generation + 1,
        head_sequence=len(chain),
        head_digest=calculated_head,
        key_id=reference.key_id,
        key_fingerprint=reference.key_fingerprint,
        record_version=reference.record_version,
    )
    request = build_compare_and_swap_request(
        reference, replacement, operation_id=operation_id,
    )
    return RetainedHistoryPinPlan(
        expected_reference=reference,
        replacement_reference=replacement,
        operation_request=request,
    )
