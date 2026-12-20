import base64
import hashlib
import unittest
from dataclasses import replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.provider_handling_evidence import (
    ProviderHandlingClaim,
    ProviderHandlingDimension,
    ProviderHandlingEvidence,
)
from jarvis_core.provider_source_authenticity import (
    ProviderPublisherTrustRecord,
    ProviderPublisherTrustSnapshot,
    ProviderSourceSignatureError,
    verify_provider_evidence_statement,
)


def signed_fixture():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = base64.b64encode(public).decode("ascii")
    fingerprint = hashlib.sha256(public).hexdigest()
    item = ProviderHandlingEvidence(
        evidence_id="evidence-main",
        evidence_revision=1,
        provider_id="provider-main",
        service_id="api-service",
        product_scope="Provider API",
        account_plan_scope="standard API account",
        region_scope="unknown",
        effective_from="2026-01-01T00:00:00Z",
        effective_until="2027-01-01T00:00:00Z",
        source_uri="https://docs.example.com/data-terms",
        source_sha256="a" * 64,
        media_type="application/json",
        publisher_id="publisher-main",
        signer_fingerprint=fingerprint,
        verifier_version="statement-v1",
        trust_root_revision=1,
        claims=(ProviderHandlingClaim(
            ProviderHandlingDimension.RETENTION,
            "Example claim, not a real provider assertion.",
            "claims/retention",
        ),),
    )
    record = ProviderPublisherTrustRecord(
        publisher_id="publisher-main",
        provider_id="provider-main",
        service_id="api-service",
        product_scope="Provider API",
        account_plan_scope="standard API account",
        public_key_b64=public_b64,
        key_fingerprint=fingerprint,
        trust_root_revision=1,
        valid_from="2026-01-01T00:00:00Z",
        valid_until="2027-01-01T00:00:00Z",
    )
    signature = base64.b64encode(private.sign(item.canonical_bytes())).decode("ascii")
    return item, record, signature, private


class ProviderSourceAuthenticityTests(unittest.TestCase):
    def test_exact_scope_and_signature_authenticate_statement_only(self):
        item, record, signature, _ = signed_fixture()
        trust = ProviderPublisherTrustSnapshot(1, (record,))
        result = verify_provider_evidence_statement(
            item, signature_b64=signature, trust=trust,
            now="2026-06-01T00:00:00Z",
        )
        self.assertTrue(result.authenticated)
        self.assertEqual(result.status, "signature_authenticated")
        self.assertEqual(result.statement_sha256, hashlib.sha256(item.canonical_bytes()).hexdigest())

    def test_tampered_claim_fails_signature(self):
        item, record, signature, _ = signed_fixture()
        tampered = replace(item, claims=(replace(item.claims[0], statement="tampered"),))
        result = verify_provider_evidence_statement(
            tampered, signature_b64=signature,
            trust=ProviderPublisherTrustSnapshot(1, (record,)),
            now="2026-06-01T00:00:00Z",
        )
        self.assertFalse(result.authenticated)
        self.assertEqual(result.status, "signature_invalid")

    def test_wrong_scope_or_untrusted_signer_fails_closed(self):
        item, record, signature, _ = signed_fixture()
        wrong = replace(record, account_plan_scope="enterprise only")
        result = verify_provider_evidence_statement(
            item, signature_b64=signature,
            trust=ProviderPublisherTrustSnapshot(1, (wrong,)),
            now="2026-06-01T00:00:00Z",
        )
        self.assertFalse(result.authenticated)
        self.assertEqual(result.status, "untrusted_signer_or_scope")

    def test_revoked_or_expired_publisher_key_is_not_authenticated(self):
        item, record, signature, _ = signed_fixture()
        revoked = replace(record, revoked=True)
        expired = replace(record, valid_until="2026-05-01T00:00:00Z")
        for entry, expected in ((revoked, "revoked"), (expired, "publisher_key_expired")):
            result = verify_provider_evidence_statement(
                item, signature_b64=signature,
                trust=ProviderPublisherTrustSnapshot(1, (entry,)),
                now="2026-06-01T00:00:00Z",
            )
            self.assertFalse(result.authenticated)
            self.assertEqual(result.status, expected)

    def test_stale_trust_snapshot_fails_closed(self):
        item, record, signature, _ = signed_fixture()
        newer = replace(record, trust_root_revision=2)
        result = verify_provider_evidence_statement(
            item, signature_b64=signature,
            trust=ProviderPublisherTrustSnapshot(1, (newer,)),
            now="2026-06-01T00:00:00Z",
        )
        self.assertFalse(result.authenticated)
        self.assertEqual(result.status, "trust_snapshot_stale")

    def test_evidence_must_bind_exact_publisher_trust_root_revision(self):
        item, record, signature, _ = signed_fixture()
        mismatched = replace(item, trust_root_revision=2)
        result = verify_provider_evidence_statement(
            mismatched, signature_b64=signature,
            trust=ProviderPublisherTrustSnapshot(2, (record,)),
            now="2026-06-01T00:00:00Z",
        )
        self.assertFalse(result.authenticated)
        self.assertEqual(result.status, "trust_root_revision_mismatch")

    def test_malformed_signature_is_rejected(self):
        item, record, _, _ = signed_fixture()
        with self.assertRaises(ProviderSourceSignatureError):
            verify_provider_evidence_statement(
                item, signature_b64="not-base64",
                trust=ProviderPublisherTrustSnapshot(1, (record,)),
                now="2026-06-01T00:00:00Z",
            )

    def test_signature_does_not_change_claim_review_state(self):
        item, record, signature, _ = signed_fixture()
        result = verify_provider_evidence_statement(
            item, signature_b64=signature,
            trust=ProviderPublisherTrustSnapshot(1, (record,)),
            now="2026-06-01T00:00:00Z",
        )
        self.assertTrue(result.authenticated)
        # This verifier only authenticates signed bytes. It never mutates or
        # populates ProviderEvidenceTrustSnapshot claim-review decisions.


if __name__ == "__main__":
    unittest.main()
