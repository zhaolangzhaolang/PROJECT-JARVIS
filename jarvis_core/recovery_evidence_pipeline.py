"""Read-only orchestration for the recovery evidence verification pipeline."""
from __future__ import annotations

import base64
from dataclasses import dataclass

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.recovery_plan_bundle import import_recovery_plan_bundle
from jarvis_core.recovery_lifecycle_evidence_snapshot import (
    import_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.recovery_lifecycle_verifier import (
    verify_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.recovery_lifecycle_verification_report import (
    build_recovery_lifecycle_verification_report,
    verify_recovery_lifecycle_verification_report,
)

PIPELINE_SCHEMA_VERSION = "0.1"


@dataclass(frozen=True)
class RecoveryEvidencePipelineResult:
    schema_version: str
    bundle_valid: bool
    snapshot_valid: bool
    verification_valid: bool
    report_built: bool
    report_reverified: bool
    plan_digest: str
    snapshot_digest: str
    report_digest: str
    disposition: str
    report_payload: bytes


def run_recovery_evidence_verification_pipeline(
    bundle_payload: bytes,
    snapshot_payload: bytes,
) -> RecoveryEvidencePipelineResult:
    """Verify a separately supplied bundle against its snapshot, then report.

    No provider is contacted, no store is mutated, no nonce is consumed, and
    no recovery action is authorized or executed.
    """
    imported_bundle = import_recovery_plan_bundle(bundle_payload)
    imported_snapshot = import_recovery_lifecycle_evidence_snapshot(snapshot_payload)
    embedded_bundle = base64.b64decode(
        imported_snapshot.snapshot["recovery_plan_bundle_b64"], validate=True,
    )
    if embedded_bundle != bundle_payload:
        raise ReferenceRejected("standalone bundle does not exactly match snapshot bundle")
    if imported_snapshot.snapshot["plan_digest"] != imported_bundle.plan_digest:
        raise ReferenceRejected("bundle and snapshot plan identity mismatch")

    verification = verify_recovery_lifecycle_evidence_snapshot(snapshot_payload)
    if not verification.evidence_valid or verification.snapshot_digest != imported_snapshot.snapshot_digest:
        raise ReferenceRejected("snapshot verification did not produce a valid bound result")

    report_payload = build_recovery_lifecycle_verification_report(snapshot_payload)
    if not verify_recovery_lifecycle_verification_report(report_payload):
        raise ReferenceRejected("generated verification report failed independent re-verification")

    # Report digest is taken from the already re-verified canonical envelope.
    import json
    from jarvis_core.provenance import canonical_json, sha256_digest
    report_object = json.loads(report_payload.decode("utf-8"))
    report_body = {key: value for key, value in report_object.items() if key != "report_digest"}
    computed_report_digest = sha256_digest(canonical_json(report_body).encode("utf-8"))
    if report_object.get("report_digest") != computed_report_digest:
        raise ReferenceRejected("report digest changed after re-verification")

    return RecoveryEvidencePipelineResult(
        schema_version=PIPELINE_SCHEMA_VERSION,
        bundle_valid=True,
        snapshot_valid=True,
        verification_valid=True,
        report_built=True,
        report_reverified=True,
        plan_digest=imported_bundle.plan_digest,
        snapshot_digest=imported_snapshot.snapshot_digest,
        report_digest=computed_report_digest,
        disposition=verification.disposition.value,
        report_payload=report_payload,
    )
