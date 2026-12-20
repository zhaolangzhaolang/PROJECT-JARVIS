import unittest
from dataclasses import replace

from jarvis_core.provider_handling_evidence import (
    ProviderEvidenceError,
    ProviderEvidenceStatus,
    ProviderEvidenceTrustSnapshot,
    ProviderHandlingClaim,
    ProviderHandlingDimension,
    ProviderHandlingEvidence,
    provider_claim_status,
    provider_evidence_status,
)


def evidence():
    return ProviderHandlingEvidence(
        evidence_id="evidence-provider-main",
        evidence_revision=1,
        provider_id="provider-main",
        service_id="api-service",
        product_scope="Provider API",
        account_plan_scope="API account, standard plan",
        region_scope="global processing; region not guaranteed",
        effective_from="2026-01-01T00:00:00Z",
        effective_until="2027-01-01T00:00:00Z",
        source_uri="https://docs.example.com/legal/data-terms",
        source_sha256="a" * 64,
        media_type="text/html",
        publisher_id="provider-publisher",
        signer_fingerprint=None,
        verifier_version="evidence-verifier-v1",
        trust_root_revision=1,
        claims=(
            ProviderHandlingClaim(
                ProviderHandlingDimension.RETENTION,
                "Retention claim excerpt for testing.",
                "section-4/paragraph-2",
            ),
            ProviderHandlingClaim(
                ProviderHandlingDimension.TRAINING_USE,
                "Training-use claim excerpt for testing.",
                "section-5/paragraph-1",
            ),
        ),
    )


class ProviderHandlingEvidenceTests(unittest.TestCase):
    def test_evidence_is_unknown_without_core_trust_membership(self):
        item = evidence()
        trust = ProviderEvidenceTrustSnapshot(1, frozenset())
        self.assertEqual(
            provider_evidence_status(item, trust, now="2026-06-01T00:00:00Z"),
            ProviderEvidenceStatus.UNKNOWN,
        )
        self.assertEqual(
            provider_claim_status(
                item, ProviderHandlingDimension.RETENTION, trust,
                now="2026-06-01T00:00:00Z",
            ),
            ProviderEvidenceStatus.UNKNOWN,
        )

    def test_exact_digest_membership_verifies_only_within_effective_interval(self):
        item = evidence()
        trust = ProviderEvidenceTrustSnapshot(2, frozenset({item.evidence_sha256}))
        self.assertEqual(
            provider_evidence_status(item, trust, now="2026-06-01T00:00:00Z"),
            ProviderEvidenceStatus.VERIFIED,
        )
        self.assertEqual(
            provider_evidence_status(item, trust, now="2027-01-01T00:00:00Z"),
            ProviderEvidenceStatus.EXPIRED,
        )
        self.assertEqual(
            provider_evidence_status(item, trust, now="2025-12-31T23:59:59Z"),
            ProviderEvidenceStatus.EXPIRED,
        )

    def test_unclaimed_dimension_remains_unknown(self):
        item = evidence()
        trust = ProviderEvidenceTrustSnapshot(1, frozenset({item.evidence_sha256}))
        self.assertEqual(
            provider_claim_status(
                item, ProviderHandlingDimension.SUBPROCESSORS, trust,
                now="2026-06-01T00:00:00Z",
            ),
            ProviderEvidenceStatus.UNKNOWN,
        )

    def test_revoked_contradicted_and_conflicted_states_are_explicit(self):
        item = evidence()
        digest = item.evidence_sha256
        cases = (
            (ProviderEvidenceTrustSnapshot(1, frozenset(), contradicted_digests=frozenset({digest})),
             ProviderEvidenceStatus.CONTRADICTED),
            (ProviderEvidenceTrustSnapshot(1, frozenset(), conflicted_digests=frozenset({digest})),
             ProviderEvidenceStatus.CONFLICTED),
            (ProviderEvidenceTrustSnapshot(1, frozenset(), revoked_digests=frozenset({digest})),
             ProviderEvidenceStatus.REVOKED),
        )
        for trust, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(
                    provider_evidence_status(item, trust, now="2026-06-01T00:00:00Z"),
                    expected,
                )

    def test_evidence_digest_binds_scope_source_and_claims(self):
        item = evidence()
        self.assertNotEqual(item.evidence_sha256, replace(item, account_plan_scope="enterprise").evidence_sha256)
        self.assertNotEqual(item.evidence_sha256, replace(item, source_sha256="b" * 64).evidence_sha256)
        self.assertNotEqual(
            item.evidence_sha256,
            replace(item, claims=(replace(item.claims[0], statement="changed"), item.claims[1])).evidence_sha256,
        )

    def test_duplicate_claim_dimension_is_rejected(self):
        item = evidence()
        with self.assertRaisesRegex(ProviderEvidenceError, "DUPLICATE_EVIDENCE_DIMENSION"):
            replace(item, claims=(item.claims[0], item.claims[0]))

    def test_bad_source_and_validity_interval_are_rejected(self):
        item = evidence()
        with self.assertRaises(ProviderEvidenceError):
            replace(item, source_uri="http://docs.example.com/terms")
        with self.assertRaises(ProviderEvidenceError):
            replace(item, effective_until="2025-01-01T00:00:00Z")

    def test_trust_snapshot_rejects_overlapping_states(self):
        item = evidence()
        digest = item.evidence_sha256
        with self.assertRaisesRegex(ProviderEvidenceError, "CONFLICTING_EVIDENCE_TRUST_STATES"):
            ProviderEvidenceTrustSnapshot(
                1, frozenset({digest}), revoked_digests=frozenset({digest}),
            )

    def test_evidence_and_claims_are_immutable(self):
        item = evidence()
        with self.assertRaises(Exception):
            item.evidence_revision = 2
        with self.assertRaises(Exception):
            item.claims[0].statement = "forged"


if __name__ == "__main__":
    unittest.main()
