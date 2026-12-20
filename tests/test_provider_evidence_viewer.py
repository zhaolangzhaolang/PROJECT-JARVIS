import hashlib
import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_evidence_review import (
    ProviderClaimReviewSnapshot,
    provider_claim_digest,
)
from jarvis_core.provider_evidence_viewer import (
    ProviderEvidenceViewerError,
    build_provider_evidence_viewer_bundle,
)
from jarvis_core.provider_handling_evidence import (
    ProviderHandlingClaim,
    ProviderHandlingDimension,
    ProviderHandlingEvidence,
)
from jarvis_core.provider_source_authenticity import ProviderSourceSignatureResult


def fixture(artifact):
    evidence = ProviderHandlingEvidence(
        evidence_id="viewer-evidence",
        evidence_revision=2,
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
        signer_fingerprint="a" * 64,
        verifier_version="viewer-v1",
        trust_root_revision=4,
        claims=(
            ProviderHandlingClaim(
                ProviderHandlingDimension.RETENTION,
                "Exact quoted claim excerpt.",
                "page-2/section-4/paragraph-1",
            ),
        ),
    )
    digest = provider_claim_digest(evidence, ProviderHandlingDimension.RETENTION)
    review = ProviderClaimReviewSnapshot(5, frozenset({digest}))
    signature = ProviderSourceSignatureResult(
        True, "signature_authenticated", evidence.publisher_id,
        evidence.signer_fingerprint, 4, evidence.evidence_sha256,
    )
    return evidence, review, signature


class ProviderEvidenceViewerTests(unittest.TestCase):
    def test_bundle_preserves_original_bytes_without_decoding_or_truncation(self):
        artifact = b"\x00PDF-like\xff\x80\n<script>alert(1)</script>"
        evidence, review, signature = fixture(artifact)
        bundle = build_provider_evidence_viewer_bundle(
            evidence, artifact_bytes=artifact,
            media_type="application/octet-stream",
            signature_result=signature, review=review,
        )
        self.assertIs(bundle.artifact_bytes, artifact)
        self.assertEqual(bundle.artifact_bytes, artifact)
        self.assertEqual(bundle.artifact_receipt.artifact_size_bytes, len(artifact))
        self.assertEqual(bundle.evidence_canonical_bytes, evidence.canonical_bytes())
        self.assertEqual(bundle.source_uri, evidence.source_uri)
        self.assertEqual(bundle.review_projection.claims[0].decision.value, "verified")

    def test_text_plain_bundle_includes_exact_derived_text_view(self):
        artifact = b"Original\\r\\nEvidence text"
        evidence, review, signature = fixture(artifact)
        evidence = __import__("dataclasses").replace(evidence, media_type="text/plain")
        bundle = build_provider_evidence_viewer_bundle(
            evidence, artifact_bytes=artifact, media_type="text/plain",
            signature_result=signature, review=review,
        )
        self.assertIsNotNone(bundle.text_view)
        self.assertEqual(bundle.text_view.text.encode("utf-8"), artifact)
        self.assertEqual(bundle.text_view.source_sha256, evidence.source_sha256)

    def test_non_text_bundle_has_no_derived_text_view(self):
        artifact = b"\\x00PDF-like\\xff"
        evidence, review, signature = fixture(artifact)
        bundle = build_provider_evidence_viewer_bundle(
            evidence, artifact_bytes=artifact, media_type="application/octet-stream",
            signature_result=signature, review=review,
        )
        self.assertIsNone(bundle.text_view)

    def test_bundle_is_immutable(self):
        artifact = b"source"
        evidence, review, signature = fixture(artifact)
        bundle = build_provider_evidence_viewer_bundle(
            evidence, artifact_bytes=artifact,
            media_type="application/octet-stream",
            signature_result=signature, review=review,
        )
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            bundle.source_uri = "https://attacker.example"

    def test_tampered_bytes_fail_before_bundle_is_created(self):
        artifact = b"original"
        evidence, review, signature = fixture(artifact)
        with self.assertRaisesRegex(ValueError, "SOURCE_ARTIFACT_DIGEST_MISMATCH"):
            build_provider_evidence_viewer_bundle(
                evidence, artifact_bytes=b"tampered",
                media_type="application/octet-stream",
                signature_result=signature, review=review,
            )

    def test_mutable_bytearray_is_rejected(self):
        artifact = b"source"
        evidence, review, signature = fixture(artifact)
        with self.assertRaisesRegex(ProviderEvidenceViewerError, "SOURCE_ARTIFACT_BYTES_REQUIRED"):
            build_provider_evidence_viewer_bundle(
                evidence, artifact_bytes=bytearray(artifact),
                media_type="application/octet-stream",
                signature_result=signature, review=review,
            )

    def test_missing_signature_keeps_claim_unknown(self):
        artifact = b"source"
        evidence, review, _ = fixture(artifact)
        bundle = build_provider_evidence_viewer_bundle(
            evidence, artifact_bytes=artifact,
            media_type="application/octet-stream",
            signature_result=None, review=review,
        )
        self.assertFalse(bundle.review_projection.publisher_signature_authenticated)
        self.assertEqual(bundle.review_projection.claims[0].decision.value, "unknown")

    def test_oversized_artifact_is_rejected_by_existing_hard_limit(self):
        artifact = b"x" * (5 * 1024 * 1024 + 1)
        evidence, review, signature = fixture(b"x")
        with self.assertRaisesRegex(ValueError, "SOURCE_ARTIFACT_SIZE_INVALID"):
            build_provider_evidence_viewer_bundle(
                evidence, artifact_bytes=artifact,
                media_type="application/octet-stream",
                signature_result=signature, review=review,
            )


if __name__ == "__main__":
    unittest.main()
