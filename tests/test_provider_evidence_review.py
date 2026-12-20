import hashlib
import unittest

from jarvis_core.provider_evidence_artifact import (
    ProviderArtifactIntegrityReceipt,
    verify_provider_source_artifact,
)
from jarvis_core.provider_evidence_review import (
    ProviderClaimDecision,
    ProviderClaimReviewSnapshot,
    project_provider_evidence_review,
    provider_claim_digest,
)
from jarvis_core.provider_handling_evidence import (
    ProviderHandlingClaim,
    ProviderHandlingDimension,
    ProviderHandlingEvidence,
)
from jarvis_core.provider_source_authenticity import ProviderSourceSignatureResult


def fixture():
    artifact = b"provider data handling terms"
    evidence = ProviderHandlingEvidence(
        evidence_id="evidence-review",
        evidence_revision=3,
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
        verifier_version="evidence-verifier-v1",
        trust_root_revision=2,
        claims=(
            ProviderHandlingClaim(
                ProviderHandlingDimension.RETENTION,
                "Data is retained for a limited period.",
                "section-2/paragraph-1",
            ),
            ProviderHandlingClaim(
                ProviderHandlingDimension.TRAINING_USE,
                "Customer content is not used for training.",
                "section-3/paragraph-4",
            ),
        ),
    )
    artifact_receipt = verify_provider_source_artifact(
        evidence, artifact_bytes=artifact,
        media_type="application/octet-stream",
    )
    signature = ProviderSourceSignatureResult(
        True, "signature_authenticated", evidence.publisher_id,
        evidence.signer_fingerprint, 2, evidence.evidence_sha256,
    )
    return evidence, artifact_receipt, signature


class ProviderEvidenceReviewProjectionTests(unittest.TestCase):
    def test_verified_claim_requires_all_three_independent_gates(self):
        evidence, artifact, signature = fixture()
        retention = provider_claim_digest(evidence, ProviderHandlingDimension.RETENTION)
        review = ProviderClaimReviewSnapshot(4, frozenset({retention}))
        projection = project_provider_evidence_review(
            evidence, artifact_receipt=artifact,
            signature_result=signature, review=review,
        )
        self.assertTrue(projection.source_integrity_passed)
        self.assertTrue(projection.publisher_signature_authenticated)
        self.assertEqual(projection.claims[0].decision, ProviderClaimDecision.VERIFIED)
        self.assertEqual(projection.claims[1].decision, ProviderClaimDecision.UNKNOWN)

    def test_review_decision_alone_never_verifies_claim(self):
        evidence, _, signature = fixture()
        retention = provider_claim_digest(evidence, ProviderHandlingDimension.RETENTION)
        projection = project_provider_evidence_review(
            evidence, artifact_receipt=None,
            signature_result=signature,
            review=ProviderClaimReviewSnapshot(1, frozenset({retention})),
        )
        self.assertFalse(projection.source_integrity_passed)
        self.assertEqual(projection.claims[0].decision, ProviderClaimDecision.UNKNOWN)

    def test_signature_alone_never_verifies_claim(self):
        evidence, artifact, signature = fixture()
        projection = project_provider_evidence_review(
            evidence, artifact_receipt=artifact,
            signature_result=signature,
            review=ProviderClaimReviewSnapshot(1, frozenset()),
        )
        self.assertEqual(projection.claims[0].decision, ProviderClaimDecision.UNKNOWN)

    def test_wrong_evidence_receipt_does_not_pass_integrity_gate(self):
        evidence, artifact, signature = fixture()
        wrong = ProviderArtifactIntegrityReceipt(
            evidence_id="other-evidence",
            evidence_revision=artifact.evidence_revision,
            evidence_sha256=artifact.evidence_sha256,
            artifact_sha256=artifact.artifact_sha256,
            artifact_size_bytes=artifact.artifact_size_bytes,
            media_type=artifact.media_type,
            integrity_status="exact_bytes_match",
        )
        retention = provider_claim_digest(evidence, ProviderHandlingDimension.RETENTION)
        projection = project_provider_evidence_review(
            evidence, artifact_receipt=wrong,
            signature_result=signature,
            review=ProviderClaimReviewSnapshot(1, frozenset({retention})),
        )
        self.assertFalse(projection.source_integrity_passed)
        self.assertEqual(projection.claims[0].decision, ProviderClaimDecision.UNKNOWN)

    def test_wrong_signature_binding_does_not_pass_authenticity_gate(self):
        evidence, artifact, signature = fixture()
        wrong = ProviderSourceSignatureResult(
            True, "signature_authenticated", signature.publisher_id,
            signature.key_fingerprint, signature.trust_snapshot_revision,
            "b" * 64,
        )
        retention = provider_claim_digest(evidence, ProviderHandlingDimension.RETENTION)
        projection = project_provider_evidence_review(
            evidence, artifact_receipt=artifact,
            signature_result=wrong,
            review=ProviderClaimReviewSnapshot(1, frozenset({retention})),
        )
        self.assertFalse(projection.publisher_signature_authenticated)
        self.assertEqual(projection.claims[0].decision, ProviderClaimDecision.UNKNOWN)

    def test_conflict_and_revocation_override_verified_membership(self):
        evidence, artifact, signature = fixture()
        retention = provider_claim_digest(evidence, ProviderHandlingDimension.RETENTION)
        cases = (
            (ProviderClaimReviewSnapshot(
                1, frozenset(), conflicted_claim_digests=frozenset({retention}),
            ), ProviderClaimDecision.CONFLICTED),
            (ProviderClaimReviewSnapshot(
                1, frozenset(), revoked_claim_digests=frozenset({retention}),
            ), ProviderClaimDecision.REVOKED),
            (ProviderClaimReviewSnapshot(
                1, frozenset(), contradicted_claim_digests=frozenset({retention}),
            ), ProviderClaimDecision.CONTRADICTED),
        )
        for review, expected in cases:
            with self.subTest(expected=expected):
                result = project_provider_evidence_review(
                    evidence, artifact_receipt=artifact,
                    signature_result=signature, review=review,
                )
                self.assertEqual(result.claims[0].decision, expected)

    def test_claim_digest_binds_statement_and_locator(self):
        evidence, _, _ = fixture()
        claim = evidence.claims[0]
        from dataclasses import replace
        from jarvis_core.provider_handling_evidence import ProviderHandlingEvidence
        changed = replace(
            evidence,
            claims=(replace(claim, source_locator="section-9"), evidence.claims[1]),
        )
        self.assertNotEqual(
            provider_claim_digest(evidence, claim.dimension),
            provider_claim_digest(changed, claim.dimension),
        )

    def test_review_snapshot_rejects_overlapping_states(self):
        digest = "a" * 64
        with self.assertRaisesRegex(ValueError, "CONFLICTING_CLAIM_REVIEW_STATES"):
            ProviderClaimReviewSnapshot(
                1, frozenset({digest}), revoked_claim_digests=frozenset({digest}),
            )


if __name__ == "__main__":
    unittest.main()
