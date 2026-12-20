import hashlib
import unittest
from dataclasses import replace

from jarvis_core.provider_evidence_artifact import (
    MAX_PROVIDER_SOURCE_ARTIFACT_BYTES,
    ProviderArtifactIntegrityError,
    verify_provider_source_artifact,
)
from jarvis_core.provider_handling_evidence import (
    ProviderHandlingClaim,
    ProviderHandlingDimension,
    ProviderHandlingEvidence,
)


def evidence_for(artifact):
    return ProviderHandlingEvidence(
        evidence_id="evidence-artifact",
        evidence_revision=1,
        provider_id="provider-main",
        service_id="api-service",
        product_scope="Provider API",
        account_plan_scope="standard API account",
        region_scope="unknown",
        effective_from="2026-01-01T00:00:00Z",
        effective_until="2027-01-01T00:00:00Z",
        source_uri="https://docs.example.com/data-terms",
        source_sha256=hashlib.sha256(artifact).hexdigest(),
        media_type="application/octet-stream",
        publisher_id="publisher-main",
        signer_fingerprint=None,
        verifier_version="artifact-check-v1",
        trust_root_revision=1,
        claims=(ProviderHandlingClaim(
            ProviderHandlingDimension.RETENTION,
            "Test excerpt only.",
            "section-1",
        ),),
    )


class ProviderEvidenceArtifactTests(unittest.TestCase):
    def test_exact_artifact_bytes_return_integrity_receipt(self):
        artifact = b"exact imported evidence artifact bytes"
        evidence = evidence_for(artifact)
        receipt = verify_provider_source_artifact(
            evidence, artifact_bytes=artifact,
            media_type="application/octet-stream",
        )
        self.assertEqual(receipt.evidence_id, evidence.evidence_id)
        self.assertEqual(receipt.artifact_sha256, evidence.source_sha256)
        self.assertEqual(receipt.artifact_size_bytes, len(artifact))
        self.assertEqual(receipt.integrity_status, "exact_bytes_match")

    def test_tampered_or_wrong_document_bytes_fail(self):
        artifact = b"original"
        evidence = evidence_for(artifact)
        with self.assertRaisesRegex(ProviderArtifactIntegrityError, "SOURCE_ARTIFACT_DIGEST_MISMATCH"):
            verify_provider_source_artifact(
                evidence, artifact_bytes=b"tampered",
                media_type="application/octet-stream",
            )

    def test_media_type_must_match_evidence_metadata(self):
        artifact = b"content"
        evidence = evidence_for(artifact)
        with self.assertRaisesRegex(ProviderArtifactIntegrityError, "SOURCE_ARTIFACT_MEDIA_TYPE_MISMATCH"):
            verify_provider_source_artifact(
                evidence, artifact_bytes=artifact, media_type="text/html",
            )

    def test_empty_oversized_and_non_bytes_inputs_fail(self):
        artifact = b"x"
        evidence = evidence_for(artifact)
        for value in (b"", "not-bytes"):
            with self.subTest(value=type(value).__name__), self.assertRaises(ProviderArtifactIntegrityError):
                verify_provider_source_artifact(
                    evidence, artifact_bytes=value, media_type="application/octet-stream",
                )
        with self.assertRaisesRegex(ProviderArtifactIntegrityError, "SOURCE_ARTIFACT_SIZE_INVALID"):
            verify_provider_source_artifact(
                evidence, artifact_bytes=b"x" * 11,
                media_type="application/octet-stream", max_bytes=10,
            )

    def test_caller_cannot_raise_global_size_limit(self):
        artifact = b"x"
        evidence = evidence_for(artifact)
        with self.assertRaisesRegex(ProviderArtifactIntegrityError, "SOURCE_ARTIFACT_LIMIT_INVALID"):
            verify_provider_source_artifact(
                evidence, artifact_bytes=artifact,
                media_type="application/octet-stream",
                max_bytes=MAX_PROVIDER_SOURCE_ARTIFACT_BYTES + 1,
            )

    def test_receipt_is_immutable_and_bound_to_evidence_revision(self):
        artifact = b"content"
        evidence = evidence_for(artifact)
        receipt = verify_provider_source_artifact(
            evidence, artifact_bytes=artifact,
            media_type="application/octet-stream",
        )
        self.assertNotEqual(
            receipt.evidence_sha256,
            verify_provider_source_artifact(
                replace(evidence, evidence_revision=2),
                artifact_bytes=artifact, media_type="application/octet-stream",
            ).evidence_sha256,
        )
        with self.assertRaises(Exception):
            receipt.integrity_status = "verified"


if __name__ == "__main__":
    unittest.main()
