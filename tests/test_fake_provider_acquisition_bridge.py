"""End-to-end tests for the fake-only durable provider acquisition bridge."""
import hashlib
import sqlite3
import unittest
from dataclasses import replace
from pathlib import Path

from jarvis_core.sqlite_store import Migration, apply_migrations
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
    ProviderTransportResponse, TlsPeerVerificationEvidence,
)
from jarvis_core.provider_acquisition_audit import authorize_provider_acquisition
from jarvis_core.provider_acquisition_store import (
    ProviderAcquisitionIntent, ProviderAcquisitionStoreError,
    SQLiteProviderAcquisitionStore,
)
from jarvis_core.fake_provider_acquisition_bridge import (
    FakeProviderAcquisitionBridgeError, FakeProviderSourceAcquisitionBridge,
    FakeProviderSourceTransport,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = sorted((ROOT / "database").glob("[0-9][0-9][0-9]_*.sql"))
NOW = "2026-12-20T12:00:00+00:00"
BODY = b"source bytes"
DIGEST = hashlib.sha256(BODY).hexdigest()


def setup_context():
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
        claims=(ProviderHandlingClaim(
            ProviderHandlingDimension.RETENTION, "Retained for 30 days", "section-2"
        ),),
    )
    endpoint_trust = EndpointIdentityTrustSnapshot(
        7, frozenset({identity.identity_sha256})
    )
    evidence_trust = ProviderEvidenceTrustSnapshot(
        9, frozenset({evidence.evidence_sha256})
    )
    dns = validate_provider_dns_answers(identity, locator, ("8.8.8.8",))
    pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
    plan = build_provider_http_request_plan(identity, locator, pin)
    authorization = authorize_provider_acquisition(
        identity, endpoint_trust, evidence, evidence_trust, locator, plan, now=NOW
    )
    return plan, authorization


def make_response(body=BODY):
    return ProviderTransportResponse(
        status_code=200,
        headers=(
            ("Content-Type", "text/plain"),
            ("Content-Length", str(len(body))),
            ("Content-Encoding", "identity"),
        ),
        body=body,
        tls_evidence=TlsPeerVerificationEvidence(
            "docs.example.com", "TLSv1.3", "b" * 64, True, True
        ),
    )


def make_store():
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.execute("PRAGMA foreign_keys=ON")
    apply_migrations(conn, [
        Migration(int(p.name[:3]), p.name, p.read_text(encoding="utf-8"))
        for p in MIGRATIONS
    ])
    return conn, SQLiteProviderAcquisitionStore(conn)


class FakeProviderAcquisitionBridgeTests(unittest.TestCase):
    def setUp(self):
        self.conn, self.store = make_store()
        self.plan, self.authorization = setup_context()
        self.bridge = FakeProviderSourceAcquisitionBridge(
            self.store, clock=lambda: NOW
        )

    def tearDown(self):
        self.conn.close()

    def test_reserves_before_fake_exchange_and_commits_exact_receipt(self):
        transport = FakeProviderSourceTransport(make_response())
        result = self.bridge.acquire(
            self.authorization, self.plan, transport,
            request_id="bridge_req_1", idempotency_key="bridge_idem_1",
        )
        self.assertEqual(transport.call_count, 1)
        self.assertEqual(result.source_bytes, BODY)
        self.assertEqual(result.receipt.body_sha256, DIGEST)
        row = self.store.get_intent("bridge_req_1")
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["artifact_sha256"], DIGEST)
        events = self.store.list_events("bridge_req_1")
        self.assertEqual(
            [event["event_type"] for event in events],
            ["intent_reserved", "acquisition_completed"],
        )

    def test_plan_mismatch_is_rejected_before_reservation_or_exchange(self):
        transport = FakeProviderSourceTransport(make_response())
        altered = replace(self.plan, request_target="/provider/other.txt")
        with self.assertRaisesRegex(FakeProviderAcquisitionBridgeError, "AUTHORIZATION_PLAN_MISMATCH"):
            self.bridge.acquire(
                self.authorization, altered, transport,
                request_id="bridge_req_2", idempotency_key="bridge_idem_2",
            )
        self.assertEqual(transport.call_count, 0)
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM provider_acquisition_intents"
        ).fetchone()[0], 0)

    def test_existing_unresolved_intent_blocks_before_fake_exchange(self):
        self.store.reserve(ProviderAcquisitionIntent(
            request_id="existing_req", idempotency_key="existing_idem",
            provider_id="provider-main", endpoint_id="provider-docs",
            endpoint_revision=2, endpoint_identity_digest="sha256:" + self.authorization.endpoint_identity_sha256,
            endpoint_trust_revision=7, evidence_id="evidence-main", evidence_revision=4,
            evidence_digest="sha256:" + self.authorization.evidence_sha256,
            evidence_trust_revision=9, source_locator_digest="sha256:" + self.authorization.locator_sha256,
            request_plan_digest="sha256:" + self.authorization.request_plan_sha256,
            expected_source_sha256=DIGEST, expected_media_type="text/plain",
            method="GET", created_at=NOW,
        ))
        transport = FakeProviderSourceTransport(make_response())
        with self.assertRaisesRegex(FakeProviderAcquisitionBridgeError, "DURABLE_RESERVATION_FAILED"):
            self.bridge.acquire(
                self.authorization, self.plan, transport,
                request_id="bridge_req_3", idempotency_key="bridge_idem_3",
            )
        self.assertEqual(transport.call_count, 0)

    def test_transport_failure_is_persisted_without_artifact_fields(self):
        transport = FakeProviderSourceTransport(make_response(), raise_on_exchange=True)
        with self.assertRaisesRegex(FakeProviderAcquisitionBridgeError, "FAKE_TRANSPORT_FAILED"):
            self.bridge.acquire(
                self.authorization, self.plan, transport,
                request_id="bridge_req_4", idempotency_key="bridge_idem_4",
            )
        row = self.store.get_intent("bridge_req_4")
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["outcome_code"], "transport_failed")
        self.assertIsNone(row["artifact_sha256"])
        self.assertIsNone(row["artifact_size"])

    def test_rejected_response_is_persisted_without_artifact_fields(self):
        transport = FakeProviderSourceTransport(make_response(b"tampered"))
        with self.assertRaisesRegex(FakeProviderAcquisitionBridgeError, "FAKE_RESPONSE_REJECTED"):
            self.bridge.acquire(
                self.authorization, self.plan, transport,
                request_id="bridge_req_5", idempotency_key="bridge_idem_5",
            )
        row = self.store.get_intent("bridge_req_5")
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["outcome_code"], "response_rejected")
        self.assertIsNone(row["artifact_sha256"])
        self.assertIsNone(row["artifact_size"])

    def test_terminal_audit_failure_leaves_unresolved_and_never_retries(self):
        self.conn.execute("""CREATE TRIGGER reject_completed_event
            BEFORE INSERT ON provider_acquisition_events
            WHEN NEW.event_type='acquisition_completed'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        transport = FakeProviderSourceTransport(make_response())
        with self.assertRaisesRegex(FakeProviderAcquisitionBridgeError, "ACQUISITION_OUTCOME_UNCERTAIN"):
            self.bridge.acquire(
                self.authorization, self.plan, transport,
                request_id="bridge_req_6", idempotency_key="bridge_idem_6",
            )
        self.assertEqual(transport.call_count, 1)
        self.assertEqual(self.store.get_intent("bridge_req_6")["status"], "reserved")
        self.assertEqual(len(self.store.list_unresolved()), 1)

    def test_only_exact_builtin_fake_transport_is_accepted(self):
        class DerivedFake(FakeProviderSourceTransport):
            pass
        derived = DerivedFake(make_response())
        with self.assertRaisesRegex(FakeProviderAcquisitionBridgeError, "FAKE_BRIDGE_INPUT_INVALID"):
            self.bridge.acquire(
                self.authorization, self.plan, derived,
                request_id="bridge_req_7", idempotency_key="bridge_idem_7",
            )
        self.assertEqual(derived.call_count, 0)


if __name__ == "__main__":
    unittest.main()
