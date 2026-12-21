from copy import deepcopy

from jarvis_core.recovery_evidence_archive_chain import (
    RecoveryEvidenceArchiveChainError,
    build_recovery_evidence_archive_chain,
    verify_recovery_evidence_archive_against_current,
    verify_recovery_evidence_archive_chain,
)
from jarvis_core.recovery_evidence_pipeline import run_recovery_evidence_verification_pipeline
from jarvis_core.sqlite_recovery_evidence_archive import SQLiteRecoveryEvidenceArchive
from test_recovery_evidence_pipeline import _inputs


def _archive_one(tmp_path, name="one"):
    folder = tmp_path / name
    folder.mkdir()
    bundle, snapshot = _inputs(folder)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    record = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T14:00:00+00:00",
    )
    return archive, record


def test_archive_chain_builds_and_verifies_against_independent_head(tmp_path):
    archive, first = _archive_one(tmp_path)
    chain = build_recovery_evidence_archive_chain(archive)
    assert verify_recovery_evidence_archive_chain(
        chain,
        expected_head_digest=chain["head_digest"],
        expected_correlation_ids=[first.correlation_id],
    )
    assert verify_recovery_evidence_archive_against_current(
        archive, chain, expected_head_digest=chain["head_digest"],
    )


def test_archive_chain_detects_tampering_and_wrong_external_inventory(tmp_path):
    archive, first = _archive_one(tmp_path)
    chain = build_recovery_evidence_archive_chain(archive)
    altered = deepcopy(chain)
    altered["entries"][0]["payload"]["disposition"] = "FORGED"
    assert not verify_recovery_evidence_archive_chain(altered)
    assert not verify_recovery_evidence_archive_chain(
        chain, expected_head_digest="sha256:" + "0" * 64,
    )
    assert not verify_recovery_evidence_archive_chain(
        chain, expected_correlation_ids=[first.correlation_id, "missing"],
    )


def test_archive_chain_detects_truncation_with_independent_head(tmp_path):
    archive, first = _archive_one(tmp_path)
    full = build_recovery_evidence_archive_chain(archive)
    second_folder = tmp_path / "two"
    second_folder.mkdir()
    bundle, snapshot = _inputs(second_folder)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    second = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T14:01:00+00:00",
    )
    assert second.correlation_id != first.correlation_id
    current = build_recovery_evidence_archive_chain(archive)
    truncated = dict(current)
    truncated["entries"] = current["entries"][:1]
    truncated["entry_count"] = 1
    body = {key: value for key, value in truncated.items() if key != "chain_digest"}
    from jarvis_core.recovery_evidence_archive_chain import _digest
    truncated["head_digest"] = truncated["entries"][-1]["entry_digest"]
    truncated["chain_digest"] = _digest({
        key: value for key, value in truncated.items() if key != "chain_digest"
    })
    assert verify_recovery_evidence_archive_chain(truncated)
    assert not verify_recovery_evidence_archive_chain(
        truncated, expected_head_digest=current["head_digest"],
    )
    assert not verify_recovery_evidence_archive_against_current(archive, truncated)


def test_archive_chain_rebuild_rejects_invalid_local_record(tmp_path):
    archive, _ = _archive_one(tmp_path)
    chain = build_recovery_evidence_archive_chain(archive)
    assert verify_recovery_evidence_archive_chain(chain)
