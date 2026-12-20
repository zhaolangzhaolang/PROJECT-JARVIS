"""Portable, strict JSON bundle codec for signed evidence checkpoints.

The codec is transport-only: it never trusts embedded keys, verifies signatures,
or advances an anchor. Callers must pass decoded bundles to the offline verifier
with independently pinned trust inputs.
"""
from __future__ import annotations

import json
from typing import Any

from jarvis_core.evidence_checkpoint import checkpoint_statement_bytes
from jarvis_core.evidence_signing import SCHEMA_VERSION, SIGNATURE_ALGORITHM


BUNDLE_FORMAT = "jarvis-evidence-checkpoint-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 1_048_576


class CheckpointBundleError(ValueError):
    """Raised when a checkpoint bundle is malformed or outside size limits."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CheckpointBundleError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise CheckpointBundleError(f"non-standard JSON constant is not allowed: {value}")


def _validate_signed_checkpoint(checkpoint: object) -> dict[str, Any]:
    if not isinstance(checkpoint, dict) or set(checkpoint) != {"statement", "signature"}:
        raise CheckpointBundleError("signed checkpoint must contain exactly statement and signature")
    signature = checkpoint["signature"]
    signature_fields = {
        "schema_version", "domain", "algorithm", "key_id",
        "key_fingerprint", "message_b64", "signature_b64",
    }
    if not isinstance(signature, dict) or set(signature) != signature_fields:
        raise CheckpointBundleError("signature envelope fields are missing or unexpected")
    if any(not isinstance(value, str) for value in signature.values()):
        raise CheckpointBundleError("signature envelope values must be strings")
    if signature["schema_version"] != SCHEMA_VERSION:
        raise CheckpointBundleError("unsupported signature envelope schema")
    if signature["algorithm"] != SIGNATURE_ALGORITHM:
        raise CheckpointBundleError("unsupported signature algorithm")
    try:
        checkpoint_statement_bytes(checkpoint["statement"])
    except (TypeError, ValueError) as exc:
        raise CheckpointBundleError("checkpoint statement is invalid") from exc
    return checkpoint


def export_checkpoint_bundle(checkpoint: dict[str, Any]) -> bytes:
    """Serialize one signed checkpoint as canonical, bounded UTF-8 JSON bytes."""
    validated = _validate_signed_checkpoint(checkpoint)
    bundle = {
        "format": BUNDLE_FORMAT,
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "checkpoint": validated,
    }
    try:
        payload = json.dumps(
            bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise CheckpointBundleError("checkpoint bundle cannot be serialized") from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise CheckpointBundleError("checkpoint bundle exceeds maximum size")
    return payload


def import_checkpoint_bundle(payload: bytes) -> dict[str, Any]:
    """Parse and structurally validate a bundle; cryptographic verification is separate."""
    if not isinstance(payload, bytes):
        raise CheckpointBundleError("bundle payload must be bytes")
    if not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise CheckpointBundleError("bundle is empty or exceeds maximum size")
    try:
        decoded = payload.decode("utf-8", errors="strict")
        bundle = json.loads(
            decoded, object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except CheckpointBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CheckpointBundleError("bundle is not valid UTF-8 JSON") from exc
    if not isinstance(bundle, dict) or set(bundle) != {"format", "schema_version", "checkpoint"}:
        raise CheckpointBundleError("bundle fields are missing or unexpected")
    if bundle["format"] != BUNDLE_FORMAT:
        raise CheckpointBundleError("unsupported checkpoint bundle format")
    if bundle["schema_version"] != BUNDLE_SCHEMA_VERSION:
        raise CheckpointBundleError("unsupported checkpoint bundle schema version")
    checkpoint = _validate_signed_checkpoint(bundle["checkpoint"])
    canonical = json.dumps(
        bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if canonical != payload:
        raise CheckpointBundleError("bundle JSON is not in canonical form")
    return checkpoint
