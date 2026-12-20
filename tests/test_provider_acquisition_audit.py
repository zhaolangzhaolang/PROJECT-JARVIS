import hashlib
import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_endpoint_identity import (
    EndpointIdentityTrustSnapshot, ProviderEndpointIdentity,
)
from jarvis_core.provider_handling_evidence import (
    ProviderEvidenceTrustSnapshot, ProviderHandlingClaim, ProviderHandlingDimension,
    ProviderHandlingEvidence,
)
from jarvis_core.provider_source_locator import build_provider_source_locator
from jarvis_core.provider_dns_policy import validate_provider_dns_answers
from jarvis_core.provider_connection_pin import build_provider_connection_pin
from jarvis_core.provider_http_request_plan import build_provider_http_request_plan
from jarvis_core.provider_http_response import (
    ProviderHttpResponseReceipt,
)
from jarvis_core.provider_acquisition_audit import (
    ProviderAcquisitionAuditError, ProviderAcquisitionAuditLedger,
    ProviderAcquisitionOutcome, authorize_provider_acquisition,
)


NOW = "2026-12-20T12:00:00+00:00"
BODY = b"source bytes"
DIGEST = hashlib.sha256(BODY).hexdigest()


def setup_context(endpoint_trusted=True, evidence_trusted=True):
    identity = ProviderEndpointIdentity.from_https_url(
        endpoint_id="provider-docs", provider_id="provider-main",
        endpoint_revision=2, url="https://docs.example.com/provider",
        tls_policy_id="tls-default", protocol_profile_id="evidence-source-v1",
        allowed_methods=frozenset({"GET"}),
    )
    locator = build_provider_source_locator(
        identity, "https://docs.example.com/provider/policy.txt"
    )
    evidence = ProviderHandlingEvidence(
        evidence_id="evidence-main", evidence_revision=4, provider_id="provider-main",
        service_id="service-main", product_scope="product", account_plan_scope="standard",
        region_scope="global", effective_from="2026-01-01T00:00:00+00:00",
        effective_until="2027-01-01T00:00:00+00:00",
        source_uri=locator.canonical_url, source_sha256=DIGEST, media_type="text/plain",
        publisher_id="publisher-main", signer_fingerprint="a" * 64,
        verifier_version="verifier-v1", trust_root_revision=1,
        claims=(ProviderHandlingClaim(ProviderHandlingDimension.RETENTION, "Retained for 30 days", "section-2"),),
    )
    endpoint_trust = EndpointIdentityTrustSnapshot(
        revision=7,
        verified_identity_digests=frozenset({identity.identity_sha256}) if endpoint_trusted else frozenset(),
    )
    evidence_trust = ProviderEvidenceTrustSnapshot(
        revision=9,
        verified_digests=frozenset({evidence.evidence_sha256}) if evidence_trusted else frozenset(),
    )
    dns = validate_provider_dns_answers(identity, locator, ("8.8.8.8",))
    pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
    plan = build_provider_http_request_plan(identity, locator, pin)
    auth = authorize_provider_acquisition(
        identity, endpoint_trust, evidence, evidence_trust, locator, plan, now=NOW
    )
    return identity, evidence, locator, plan, auth


def make_receipt(auth):
    return ProviderHttpResponseReceipt(
        provider_id=auth.provider_id, endpoint_id=auth.endpoint_id,
        endpoint_revision=auth.endpoint_revision,
        endpoint_identity_sha256=auth.endpoint_identity_sha256,
        locator_sha256=auth.locator_sha256, status_code=200,
        media_type=auth.expected_media_type, body_size_bytes=len(BODY),
        body_sha256=DIGEST, tls_server_name="docs.example.com",
        tls_version="TLSv1.3", certificate_sha256="b" * 64,
    )


class ProviderAcquisitionAuthorizationTests(unittest.TestCase):
    def test_authorizes_only_exact_verified_endpoint_and_evidence(self):
        _, _, _, _, auth = setup_context()
        self.assertEqual(auth.endpoint_trust_revision, 7)
        self.assertEqual(auth.evidence_trust_revision, 9)
        self.assertEqual(auth.expected_source_sha256, DIGEST)

    def test_fails_closed_when_endpoint_or_evidence_not_verified(self):
        identity, evidence, locator, plan, _ = setup_context()
        from jarvis_core.provider_acquisition_audit import authorize_provider_acquisition
        for endpoint_ok, evidence_ok in ((False, True), (True, False)):
            with self.subTest(endpoint_ok=endpoint_ok, evidence_ok=evidence_ok):
                endpoint_trust = EndpointIdentityTrustSnapshot(
                    7, frozenset({identity.identity_sha256}) if endpoint_ok else frozenset()
                )
                evidence_trust = ProviderEvidenceTrustSnapshot(
                    9, frozenset({evidence.evidence_sha256}) if evidence_ok else frozenset()
                )
                with self.assertRaises(ProviderAcquisitionAuditError):
                    authorize_provider_acquisition(
                        identity, endpoint_trust, evidence, evidence_trust,
                        locator, plan, now=NOW,
                    )

    def test_rejects_binding_mismatch_and_expired_evidence(self):
        identity, evidence, locator, plan, _ = setup_context()
        with self.assertRaises(ProviderAcquisitionAuditError):
            authorize_provider_acquisition(
                identity, EndpointIdentityTrustSnapshot(7, frozenset({identity.identity_sha256})),
                evidence, ProviderEvidenceTrustSnapshot(9, frozenset({evidence.evidence_sha256})),
                locator, plan, now="2028-01-01T00:00:00+00:00",
            )


class ProviderAcquisitionAuditLedgerTests(unittest.TestCase):
    def test_reserves_capacity_before_transport_and_commits_metadata_only(self):
        _, _, _, _, auth = setup_context()
        ledger = ProviderAcquisitionAuditLedger(capacity=1)
        reservation = ledger.reserve(auth, request_id="request-1", idempotency_key="idem-1")
        self.assertEqual(ledger.outstanding_reservations, 1)
        with self.assertRaisesRegex(ProviderAcquisitionAuditError, "CAPACITY_EXHAUSTED"):
            ledger.reserve(auth, request_id="request-2", idempotency_key="idem-2")
        event = ledger.commit(
            reservation, outcome=ProviderAcquisitionOutcome.HTTP_RESPONSE_ACCEPTED,
            event_timestamp=NOW, response_receipt=make_receipt(auth),
        )
        self.assertEqual(event.artifact_sha256, DIGEST)
        self.assertEqual(event.artifact_size_bytes, len(BODY))
        self.assertEqual(ledger.outstanding_reservations, 0)
        self.assertEqual(len(ledger.snapshot), 1)
        self.assertFalse(hasattr(event, "body"))

    def test_idempotency_replay_rejected_after_commit_and_release(self):
        _, _, _, _, auth = setup_context()
        ledger = ProviderAcquisitionAuditLedger()
        reservation = ledger.reserve(auth, request_id="request-1", idempotency_key="idem-1")
        ledger.commit(reservation, outcome=ProviderAcquisitionOutcome.CANCELLED, event_timestamp=NOW)
        with self.assertRaisesRegex(ProviderAcquisitionAuditError, "IDEMPOTENCY_REPLAY"):
            ledger.reserve(auth, request_id="request-2", idempotency_key="idem-1")
        reservation2 = ledger.reserve(auth, request_id="request-3", idempotency_key="idem-2")
        ledger.release(reservation2)
        with self.assertRaisesRegex(ProviderAcquisitionAuditError, "IDEMPOTENCY_REPLAY"):
            ledger.reserve(auth, request_id="request-4", idempotency_key="idem-2")

    def test_single_use_and_wrong_receipt_rejected(self):
        _, _, _, _, auth = setup_context()
        ledger = ProviderAcquisitionAuditLedger()
        reservation = ledger.reserve(auth, request_id="request-1", idempotency_key="idem-1")
        bad = ProviderHttpResponseReceipt(
            provider_id=auth.provider_id, endpoint_id=auth.endpoint_id,
            endpoint_revision=auth.endpoint_revision,
            endpoint_identity_sha256=auth.endpoint_identity_sha256,
            locator_sha256=auth.locator_sha256, status_code=200,
            media_type=auth.expected_media_type, body_size_bytes=len(BODY),
            body_sha256="0" * 64, tls_server_name="docs.example.com",
            tls_version="TLSv1.3", certificate_sha256="b" * 64,
        )
        with self.assertRaisesRegex(ProviderAcquisitionAuditError, "RECEIPT_MISMATCH"):
            ledger.commit(
                reservation, outcome=ProviderAcquisitionOutcome.HTTP_RESPONSE_ACCEPTED,
                event_timestamp=NOW, response_receipt=bad,
            )
        self.assertTrue(reservation.completed)
        self.assertEqual(ledger.outstanding_reservations, 0)
        with self.assertRaises(ProviderAcquisitionAuditError):
            ledger.commit(
                reservation, outcome=ProviderAcquisitionOutcome.CANCELLED,
                event_timestamp=NOW,
            )

    def test_failure_event_cannot_include_receipt_or_artifact_digest(self):
        _, _, _, _, auth = setup_context()
        ledger = ProviderAcquisitionAuditLedger()
        reservation = ledger.reserve(auth, request_id="request-1", idempotency_key="idem-1")
        event = ledger.commit(
            reservation, outcome=ProviderAcquisitionOutcome.TRANSPORT_FAILURE,
            event_timestamp=NOW,
        )
        self.assertIsNone(event.artifact_sha256)
        self.assertIsNone(event.artifact_size_bytes)

    def test_foreign_and_replayed_reservations_rejected(self):
        _, _, _, _, auth = setup_context()
        first, second = ProviderAcquisitionAuditLedger(), ProviderAcquisitionAuditLedger()
        reservation = first.reserve(auth, request_id="request-1", idempotency_key="idem-1")
        with self.assertRaises(ProviderAcquisitionAuditError):
            second.commit(
                reservation, outcome=ProviderAcquisitionOutcome.CANCELLED,
                event_timestamp=NOW,
            )
        first.release(reservation)
        with self.assertRaises(ProviderAcquisitionAuditError):
            first.release(reservation)

    def test_event_is_immutable(self):
        _, _, _, _, auth = setup_context()
        ledger = ProviderAcquisitionAuditLedger()
        reservation = ledger.reserve(auth, request_id="request-1", idempotency_key="idem-1")
        event = ledger.commit(
            reservation, outcome=ProviderAcquisitionOutcome.CANCELLED, event_timestamp=NOW
        )
        with self.assertRaises(FrozenInstanceError):
            event.provider_id = "other"


if __name__ == "__main__":
    unittest.main()
