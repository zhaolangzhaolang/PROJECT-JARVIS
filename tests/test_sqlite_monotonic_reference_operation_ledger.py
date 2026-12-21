import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from pathlib import Path

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner
from jarvis_core.monotonic_reference import (
    MonotonicReference, ReferenceConflict, ReferenceOperationRequest,
    ReferenceOperationStatus, ReferenceOperationStatusResponse, ReferenceReceipt,
    ReferenceFreshnessRejected, ReferenceAuthenticationRejected,
    build_enrollment_request, reference_record_digest,
    REFERENCE_OPERATION_STATUS_DOMAIN, build_reference_operation_status_statement,
    verify_retained_reference_operation_status_observation,
    audit_retained_reference_operation_status_history,
    export_retained_operation_status_audit_report,
)
from jarvis_core.provenance import canonical_json
from jarvis_core.retained_history_chain import verify_retained_history_chain, RetainedHistoryChainError
from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
    SQLiteMonotonicReferenceOperationLedger,
)


class SQLiteMonotonicReferenceOperationLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "operations.sqlite3"
        self.ledger = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.record = MonotonicReference(
            repository_instance_id="repo-instance", generation=1,
            head_sequence=0, head_digest=None, key_id="key-1",
            key_fingerprint="fingerprint-1",
        )
        self.request = build_enrollment_request(self.record, operation_id="op-1")

    def tearDown(self):
        self.temp.cleanup()

    def response(self, status):
        return ReferenceOperationStatusResponse(
            self.request.operation_id, self.request.request_digest, status)

    def test_startup_fails_closed_on_corrupted_database_file(self):
        self.path.write_bytes(b"not a valid sqlite database")
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            SQLiteMonotonicReferenceOperationLedger(self.path)

    def test_get_rejects_invalid_request_shape_with_typed_error(self):
        from jarvis_core.monotonic_reference import ReferenceRejected
        with self.assertRaises(ReferenceRejected):
            self.ledger.get(None)

    def test_put_verified_response_authenticates_before_persisting(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "v" * 48
        statement = build_reference_operation_status_statement(
            self.request,
            response,
            nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        stored = self.ledger.put_verified_response(
            self.request,
            response,
            envelope,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        self.assertEqual(stored, response)
        self.assertEqual(self.ledger.get(self.request), response)
        self.assertEqual(
            self.ledger.get_verification_envelope(self.request), envelope
        )
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        retained = reopened.get_verification_envelope(self.request)
        self.assertEqual(retained, envelope)
        from jarvis_core.monotonic_reference import (
            verify_reference_operation_status_response,
        )
        verified_after_restart = verify_reference_operation_status_response(
            reopened.get(self.request),
            self.request,
            retained,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        self.assertEqual(verified_after_restart, response)

    def test_put_verified_response_rejects_wrong_nonce_without_persisting(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request,
            response,
            nonce="a" * 48,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        with self.assertRaises(ReferenceFreshnessRejected):
            self.ledger.put_verified_response(
                self.request,
                response,
                envelope,
                expected_nonce="b" * 48,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        self.assertIsNone(self.ledger.get(self.request))


    def test_put_verified_response_rejects_expired_proof_without_persisting(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request,
            response,
            nonce="e" * 48,
            issued_at=(now - timedelta(minutes=2)).isoformat(),
            expires_at=(now - timedelta(minutes=1)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        with self.assertRaises(ReferenceFreshnessRejected):
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce="e" * 48,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        self.assertIsNone(self.ledger.get(self.request))

    def test_put_verified_response_rejects_untrusted_key_without_persisting(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        other_signer = EphemeralEd25519TestSigner(key_id="other-provider")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "k" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        with self.assertRaises(ReferenceAuthenticationRejected):
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=other_signer.public_key_b64,
                expected_provider_key_id=other_signer.key_id,
                now=now,
            )
        self.assertIsNone(self.ledger.get(self.request))


    def test_put_verified_response_rejects_wrong_provider_key_id_without_persisting(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "i" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        with self.assertRaises(ReferenceAuthenticationRejected):
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id="different-provider",
                now=now,
            )
        self.assertIsNone(self.ledger.get(self.request))

    def test_put_verified_response_rejects_signed_response_substitution_without_persisting(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        signed_response = self.response(ReferenceOperationStatus.UNKNOWN)
        substituted_response = self.response(ReferenceOperationStatus.CONFLICT)
        nonce = "s" * 48
        statement = build_reference_operation_status_statement(
            self.request, signed_response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        from jarvis_core.monotonic_reference import ReferenceMalformedResponse
        with self.assertRaises(ReferenceMalformedResponse):
            self.ledger.put_verified_response(
                self.request, substituted_response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        self.assertIsNone(self.ledger.get(self.request))


    def test_verified_not_submitted_cannot_overwrite_prior_unknown_observation(self):
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        nonce = "r" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        with self.assertRaises(ReferenceConflict):
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        self.assertEqual(
            self.ledger.get(self.request).status,
            ReferenceOperationStatus.UNKNOWN,
        )


    def test_unverified_local_observation_has_no_retained_signature_envelope(self):
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, response)
        self.assertIsNone(self.ledger.get_verification_envelope(self.request))

    def test_verified_signature_envelope_tampering_fails_closed(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "t" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        self.ledger.put_verified_response(
            self.request, response, envelope,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET verification_json=? WHERE operation_id=?",
                ('{"domain":"tampered"}', self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get_verification_envelope(self.request)


    def test_verified_signature_history_is_retained_in_append_order(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        envelopes = []
        for nonce in ("h" * 48, "j" * 48):
            statement = build_reference_operation_status_statement(
                self.request, response, nonce=nonce,
                issued_at=(now - timedelta(seconds=5)).isoformat(),
                expires_at=(now + timedelta(seconds=20)).isoformat(),
            )
            envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
            envelopes.append(envelope)
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        history = SQLiteMonotonicReferenceOperationLedger(
            self.path
        ).get_verification_history(self.request)
        self.assertEqual(len(history), 2)
        self.assertEqual(
            [entry["signature_envelope"] for entry in history], envelopes
        )
        self.assertEqual(
            [entry["response"]["status"] for entry in history],
            [ReferenceOperationStatus.UNKNOWN.value] * 2,
        )


    def test_exported_history_chain_is_stable_after_reopen_and_uses_external_pin(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-chain")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        for nonce in ("chain-a-" + "a" * 40, "chain-b-" + "b" * 40):
            statement = build_reference_operation_status_statement(
                self.request, response, nonce=nonce,
                issued_at=(now - timedelta(seconds=5)).isoformat(),
                expires_at=(now + timedelta(seconds=20)).isoformat(),
            )
            envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        first = self.ledger.export_verification_history_chain(self.request)
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        second = reopened.export_verification_history_chain(self.request)
        self.assertEqual(first, second)
        self.assertEqual(first["schema_version"], "0.1")
        self.assertEqual(first["operation_id"], self.request.operation_id)
        self.assertEqual(len(first["chain"]), 2)
        self.assertEqual(first["head_digest"], first["chain"][-1]["entry_digest"])
        self.assertTrue(verify_retained_history_chain(
            first["chain"], expected_head_digest=first["head_digest"],
        ))
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(
                first["chain"][:-1], expected_head_digest=first["head_digest"],
            )

    def test_external_head_detects_rebuilt_chain_after_middle_history_deletion(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-chain-pin")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        for index, char in enumerate(("a", "b", "c")):
            nonce = f"pin-{index}-" + char * 40
            statement = build_reference_operation_status_statement(
                self.request, response, nonce=nonce,
                issued_at=(now - timedelta(seconds=5)).isoformat(),
                expires_at=(now + timedelta(seconds=20)).isoformat(),
            )
            envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        original = self.ledger.export_verification_history_chain(self.request)
        independently_retained_head = original["head_digest"]
        history = self.ledger.get_verification_history(self.request)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET verification_history_json=? WHERE operation_id=?",
                (canonical_json([history[0], history[2]]), self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        rebuilt = SQLiteMonotonicReferenceOperationLedger(
            self.path
        ).export_verification_history_chain(self.request)
        self.assertEqual(len(rebuilt["chain"]), 2)
        self.assertNotEqual(rebuilt["head_digest"], independently_retained_head)
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(
                rebuilt["chain"],
                expected_head_digest=independently_retained_head,
            )

    def test_empty_exported_history_chain_has_explicit_empty_pin(self):
        exported = self.ledger.export_verification_history_chain(self.request)
        self.assertEqual(exported["chain"], [])
        self.assertIsNone(exported["head_digest"])
        self.assertTrue(verify_retained_history_chain(
            exported["chain"], expected_head_digest=None,
        ))

    def test_verification_history_rejects_status_regression(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "w" * 48
        statement = build_reference_operation_status_statement(
            self.request, unknown, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        self.ledger.put_verified_response(
            self.request, unknown, envelope,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        regressed = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        def payload(item):
            return {
                "operation_id": item.operation_id,
                "request_digest": item.request_digest,
                "status": item.status.value,
                "receipt": None,
                "resulting_record": None,
            }
        history = [
            {"response": payload(unknown), "signature_envelope": envelope},
            {"response": payload(regressed), "signature_envelope": envelope},
        ]
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET response_json=?, verification_history_json=? "
                "WHERE operation_id=?",
                (
                    canonical_json(payload(regressed)),
                    canonical_json(history),
                    self.request.operation_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get_verification_history(self.request)
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get(self.request)
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get_verification_envelope(self.request)

    def test_unverified_status_update_does_not_erase_prior_signed_history(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "m" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        self.ledger.put_verified_response(
            self.request, response, envelope,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id, self.request.request_digest,
            ReferenceOperationStatus.COMMITTED,
            ReferenceReceipt(
                self.request.operation_id, self.record.repository_instance_id,
                None, 1, reference_record_digest(self.record),
            ),
            self.record,
        )
        self.ledger.put(self.request, committed)
        history = self.ledger.get_verification_history(self.request)
        self.assertEqual(len(history), 1)
        self.assertEqual(
            history[0]["signature_envelope"], envelope
        )
        self.assertIsNone(self.ledger.get_verification_envelope(self.request))


    def test_verification_history_rejects_tampered_response_binding(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "z" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        self.ledger.put_verified_response(
            self.request, response, envelope,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET verification_history_json=? "
                "WHERE operation_id=?",
                ('[{"response":{"operation_id":"other","request_digest":"bad",'
                 '"status":"UNKNOWN","receipt":null,"resulting_record":null},'
                 '"signature_envelope":{}}]', self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises((ReferenceConflict, SQLiteMonotonicReferenceOperationLedgerError)):
            self.ledger.get_verification_history(self.request)


    def test_verification_history_rejects_duplicate_json_keys(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "q" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        self.ledger.put_verified_response(
            self.request, response, envelope,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET verification_history_json=? WHERE operation_id=?",
                ('[{"response":{},"response":{},'
                 '"signature_envelope":{}}]', self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get_verification_history(self.request)

    def test_verification_history_rejects_current_projection_mismatch(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "r" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        self.ledger.put_verified_response(
            self.request, response, envelope,
            expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        changed = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET response_json=? WHERE operation_id=?",
                (json.dumps({
                    "operation_id": changed.operation_id,
                    "request_digest": changed.request_digest,
                    "status": changed.status.value,
                    "receipt": None,
                    "resulting_record": None,
                }, sort_keys=True, separators=(",", ":")), self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get_verification_history(self.request)


    def test_verified_status_and_history_update_roll_back_atomically(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        initial = self.response(ReferenceOperationStatus.UNKNOWN)
        first_nonce = "s" * 48
        first_statement = build_reference_operation_status_statement(
            self.request, initial, nonce=first_nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        first_envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, first_statement)
        self.ledger.put_verified_response(
            self.request, initial, first_envelope,
            expected_nonce=first_nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id, self.request.request_digest,
            ReferenceOperationStatus.COMMITTED,
            ReferenceReceipt(
                self.request.operation_id, self.record.repository_instance_id,
                None, 1, reference_record_digest(self.record),
            ),
            self.record,
        )
        second_nonce = "t" * 48
        second_statement = build_reference_operation_status_statement(
            self.request, committed, nonce=second_nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        second_envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, second_statement)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE TRIGGER reject_verified_update BEFORE UPDATE ON operation_ledger "
                "BEGIN SELECT RAISE(ABORT, 'injected verified update failure'); END"
            )
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.put_verified_response(
                self.request, committed, second_envelope,
                expected_nonce=second_nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        self.assertEqual(self.ledger.get(self.request), initial)
        self.assertEqual(
            self.ledger.get_verification_envelope(self.request), first_envelope
        )
        self.assertEqual(
            [item["signature_envelope"] for item in
             self.ledger.get_verification_history(self.request)],
            [first_envelope],
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER reject_verified_update")
        finally:
            conn.close()
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.assertEqual(reopened.get(self.request), initial)
        self.assertEqual(
            reopened.get_verification_envelope(self.request), first_envelope
        )


    def test_verified_insert_failure_persists_neither_response_nor_history(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-test")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce = "u" * 48
        statement = build_reference_operation_status_statement(
            self.request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE TRIGGER reject_verified_insert BEFORE INSERT ON operation_ledger "
                "BEGIN SELECT RAISE(ABORT, 'injected verified insert failure'); END"
            )
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )
        self.assertIsNone(self.ledger.get(self.request))
        self.assertIsNone(self.ledger.get_verification_envelope(self.request))
        self.assertEqual(self.ledger.get_verification_history(self.request), [])
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER reject_verified_insert")
        finally:
            conn.close()
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.assertIsNone(reopened.get(self.request))

    def test_unknown_round_trips_after_reopen(self):
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, response)
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.assertEqual(reopened.get(self.request), response)

    def test_get_rejects_noncanonical_persisted_response(self):
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, response)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET response_json=? WHERE operation_id=?",
                ('{ "operation_id": "op-1" }', self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get(self.request)

    def test_get_rejects_duplicate_keys_in_persisted_response(self):
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET response_json=? WHERE operation_id=?",
                (
                    '{"operation_id":"op-1","operation_id":"op-2"}',
                    self.request.operation_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get(self.request)

    def test_get_rejects_stored_request_digest_tampering(self):
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET request_digest=? WHERE operation_id=?",
                ("sha256:" + "0" * 64, self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(ReferenceConflict):
            self.ledger.get(self.request)

    def test_put_rejects_tampered_stored_response_instead_of_overwriting(self):
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            _response_payload,
        )
        tampered = ReferenceOperationStatusResponse(
            self.request.operation_id,
            "sha256:" + "0" * 64,
            ReferenceOperationStatus.UNKNOWN,
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET response_json=? WHERE operation_id=?",
                (_response_payload(tampered), self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(
                self.request, self.response(ReferenceOperationStatus.UNKNOWN)
            )
        with self.assertRaises(ReferenceConflict):
            self.ledger.get(self.request)

    def test_get_rejects_stored_request_json_tampering(self):
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET request_json=? WHERE operation_id=?",
                ('{"operation_id":"tampered"}', self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(ReferenceConflict):
            self.ledger.get(self.request)

    def test_get_fails_closed_on_malformed_canonical_response_shape(self):
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        malformed = (
            '{"operation_id":"op-1","receipt":{"unexpected":"field"},'
            '"request_digest":"' + self.request.request_digest + '",'
            '"resulting_record":null,"status":"COMMITTED"}'
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE operation_ledger SET response_json=? WHERE operation_id=?",
                (malformed, self.request.operation_id),
            )
            conn.commit()
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.get(self.request)

    def test_rejected_response_is_not_persisted(self):
        invalid = ReferenceOperationStatusResponse(
            self.request.operation_id,
            "sha256:" + "0" * 64,
            ReferenceOperationStatus.UNKNOWN,
        )
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(self.request, invalid)
        self.assertIsNone(self.ledger.get(self.request))

    def test_same_operation_and_response_is_idempotent(self):
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, response)
        self.assertEqual(self.ledger.put(self.request, response), response)

    def test_same_operation_id_different_request_conflicts(self):
        changed = MonotonicReference(
            repository_instance_id="repo-instance", generation=1,
            head_sequence=0, head_digest=None, key_id="key-2",
            key_fingerprint="fingerprint-2",
        )
        changed_request = build_enrollment_request(changed, operation_id="op-1")
        self.assertNotEqual(self.request.request_digest, changed_request.request_digest)
        self.ledger.put(self.request, self.response(ReferenceOperationStatus.UNKNOWN))
        self.assertIsNotNone(self.ledger.get(self.request))
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(changed_request, ReferenceOperationStatusResponse(
                "op-1", changed_request.request_digest, ReferenceOperationStatus.UNKNOWN))
        # The rejected request must not alter the original operation binding.
        self.assertEqual(
            self.ledger.get(self.request).status, ReferenceOperationStatus.UNKNOWN
        )
        with self.assertRaises(ReferenceConflict):
            self.ledger.get(changed_request)

    def test_not_submitted_can_advance_directly_to_committed(self):
        not_submitted = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        receipt = ReferenceReceipt(
            self.request.operation_id, self.record.repository_instance_id,
            None, 1, reference_record_digest(self.record))
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id, self.request.request_digest,
            ReferenceOperationStatus.COMMITTED, receipt, self.record)
        self.ledger.put(self.request, not_submitted)
        self.ledger.put(self.request, committed)
        self.assertEqual(self.ledger.get(self.request), committed)

    def test_unknown_can_be_resolved_to_committed_and_is_terminal(self):
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, unknown)
        from jarvis_core.monotonic_reference import ReferenceReceipt
        receipt = ReferenceReceipt(
            self.request.operation_id, self.record.repository_instance_id,
            None, 1, reference_record_digest(self.record))
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id, self.request.request_digest,
            ReferenceOperationStatus.COMMITTED, receipt, self.record)
        self.ledger.put(self.request, committed)
        self.assertEqual(self.ledger.get(self.request), committed)
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(self.request, unknown)

    def test_rejected_terminal_replacement_releases_sqlite_write_lock(self):
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id,
            self.request.request_digest,
            ReferenceOperationStatus.COMMITTED,
            ReferenceReceipt(
                self.request.operation_id,
                self.record.repository_instance_id,
                None,
                1,
                reference_record_digest(self.record),
            ),
            self.record,
        )
        self.ledger.put(self.request, committed)
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(
                self.request, self.response(ReferenceOperationStatus.UNKNOWN)
            )
        # A rejected write must not leave BEGIN IMMEDIATE held by a leaked transaction.
        probe = sqlite3.connect(self.path, timeout=0, isolation_level=None)
        try:
            probe.execute("BEGIN IMMEDIATE")
            probe.execute("ROLLBACK")
        finally:
            probe.close()
        self.assertEqual(self.ledger.get(self.request), committed)

    def test_unknown_can_be_resolved_to_conflict_and_is_terminal(self):
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        conflict = self.response(ReferenceOperationStatus.CONFLICT)
        self.ledger.put(self.request, unknown)
        self.ledger.put(self.request, conflict)
        self.assertEqual(self.ledger.get(self.request), conflict)
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(self.request, unknown)
        self.assertEqual(self.ledger.get(self.request), conflict)

    def test_operation_ids_are_scoped_by_request_not_repository_guess(self):
        other = MonotonicReference(
            repository_instance_id="other-repo", generation=1,
            head_sequence=0, head_digest=None, key_id="key-1",
            key_fingerprint="fingerprint-1",
        )
        other_request = build_enrollment_request(other, operation_id="op-1")
        self.assertNotEqual(self.request.request_digest, other_request.request_digest)
        self.ledger.put(self.request, self.response(ReferenceOperationStatus.UNKNOWN))
        self.assertIsNotNone(self.ledger.get(self.request))
        with self.assertRaises(ReferenceConflict):
            self.ledger.get(other_request)

    def test_two_instances_concurrently_put_same_request_are_idempotent(self):
        second = SQLiteMonotonicReferenceOperationLedger(self.path)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        barrier = Barrier(2)

        def write(ledger):
            barrier.wait()
            return ledger.put(self.request, response)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(write, (self.ledger, second)))
        self.assertEqual(results, [response, response])
        self.assertEqual(second.get(self.request), response)

    def test_two_instances_concurrently_bind_operation_id_to_only_one_request(self):
        second = SQLiteMonotonicReferenceOperationLedger(self.path)
        changed = MonotonicReference(
            repository_instance_id="repo-instance", generation=1,
            head_sequence=0, head_digest=None, key_id="key-2",
            key_fingerprint="fingerprint-2",
        )
        changed_request = build_enrollment_request(changed, operation_id="op-1")
        barrier = Barrier(2)

        def write(ledger, request):
            barrier.wait()
            response = ReferenceOperationStatusResponse(
                request.operation_id, request.request_digest,
                ReferenceOperationStatus.UNKNOWN)
            try:
                ledger.put(request, response)
                return ("committed", request)
            except ReferenceConflict:
                return ("conflict", request)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda args: write(*args),
                ((self.ledger, self.request), (second, changed_request)),
            ))
        winners = [request for status, request in results if status == "committed"]
        self.assertEqual(len(winners), 1)
        self.assertEqual([status for status, _ in results].count("conflict"), 1)
        winner = winners[0]
        stored = (self.ledger if winner == self.request else second).get(winner)
        self.assertEqual(stored.status, ReferenceOperationStatus.UNKNOWN)

    def test_concurrent_terminal_resolution_allows_only_one_winner(self):
        second = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id,
            self.request.request_digest,
            ReferenceOperationStatus.COMMITTED,
            ReferenceReceipt(
                self.request.operation_id,
                self.record.repository_instance_id,
                None,
                1,
                reference_record_digest(self.record),
            ),
            self.record,
        )
        conflicted = self.response(ReferenceOperationStatus.CONFLICT)
        barrier = Barrier(2)

        def resolve(ledger, response):
            barrier.wait()
            try:
                ledger.put(self.request, response)
                return ("accepted", response)
            except ReferenceConflict:
                return ("rejected", response)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda args: resolve(*args),
                ((self.ledger, committed), (second, conflicted)),
            ))
        self.assertEqual(
            [state for state, _ in results].count("accepted"), 1
        )
        self.assertEqual(
            [state for state, _ in results].count("rejected"), 1
        )
        stored = self.ledger.get(self.request)
        self.assertIn(
            stored.status,
            {ReferenceOperationStatus.COMMITTED, ReferenceOperationStatus.CONFLICT},
        )
        self.assertNotEqual(stored.status, ReferenceOperationStatus.UNKNOWN)

    def test_write_lock_timeout_fails_closed_without_partial_record(self):
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        zero_wait_ledger = SQLiteMonotonicReferenceOperationLedger(
            self.path, busy_timeout_ms=0
        )
        blocker = sqlite3.connect(self.path, isolation_level=None)
        try:
            blocker.execute("BEGIN IMMEDIATE")
            with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
                zero_wait_ledger.put(
                    self.request, self.response(ReferenceOperationStatus.UNKNOWN)
                )
        finally:
            blocker.execute("ROLLBACK")
            blocker.close()
        self.assertIsNone(self.ledger.get(self.request))
        # Retrying the exact request after the transient lock clears is safe.
        recovered = self.response(ReferenceOperationStatus.UNKNOWN)
        self.assertEqual(self.ledger.put(self.request, recovered), recovered)
        self.assertEqual(self.ledger.get(self.request), recovered)

    def test_update_failure_preserves_previous_observed_status(self):
        self.ledger.put(
            self.request, self.response(ReferenceOperationStatus.UNKNOWN)
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE TRIGGER reject_operation_update "
                "BEFORE UPDATE ON operation_ledger "
                "BEGIN SELECT RAISE(ABORT, 'injected update failure'); END"
            )
        finally:
            conn.close()
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id,
            self.request.request_digest,
            ReferenceOperationStatus.COMMITTED,
            ReferenceReceipt(
                self.request.operation_id,
                self.record.repository_instance_id,
                None,
                1,
                reference_record_digest(self.record),
            ),
            self.record,
        )
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            self.ledger.put(self.request, committed)
        self.assertEqual(
            self.ledger.get(self.request).status, ReferenceOperationStatus.UNKNOWN
        )
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER reject_operation_update")
        finally:
            conn.close()
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.assertEqual(
            reopened.get(self.request).status, ReferenceOperationStatus.UNKNOWN
        )

    def test_insert_failure_rolls_back_without_partial_record(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE TRIGGER reject_operation_insert "
                "BEFORE INSERT ON operation_ledger "
                "BEGIN SELECT RAISE(ABORT, 'injected insert failure'); END"
            )
        finally:
            conn.close()
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        with self.assertRaises(Exception):
            self.ledger.put(self.request, response)
        conn = sqlite3.connect(self.path)
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM operation_ledger WHERE operation_id=?",
                (self.request.operation_id,),
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 0)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER reject_operation_insert")
        finally:
            conn.close()
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.assertIsNone(reopened.get(self.request))
    def test_rejects_nullable_request_digest_column(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE operation_ledger")
            conn.execute(
                "CREATE TABLE operation_ledger ("
                "operation_id TEXT NOT NULL PRIMARY KEY, "
                "request_digest TEXT, request_json TEXT NOT NULL, "
                "response_json TEXT NOT NULL)"
            )
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            SQLiteMonotonicReferenceOperationLedger(self.path)

    def test_rejects_missing_operation_id_primary_key(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE operation_ledger")
            conn.execute(
                "CREATE TABLE operation_ledger ("
                "operation_id TEXT NOT NULL, request_digest TEXT NOT NULL, "
                "request_json TEXT NOT NULL, response_json TEXT NOT NULL)"
            )
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            SQLiteMonotonicReferenceOperationLedger(self.path)

    def test_rejects_unexpected_schema_trigger(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE TRIGGER unexpected_ledger_trigger "
                "AFTER INSERT ON operation_ledger BEGIN SELECT 1; END"
            )
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            SQLiteMonotonicReferenceOperationLedger(self.path)

    def test_rejects_unexpected_schema_index(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE INDEX unexpected_ledger_index "
                "ON operation_ledger(request_digest)"
            )
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            SQLiteMonotonicReferenceOperationLedger(self.path)

    def test_rejects_unexpected_schema_table(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("CREATE TABLE unexpected_data (value TEXT)")
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            SQLiteMonotonicReferenceOperationLedger(self.path)

    def test_rejects_unexpected_schema_view(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE VIEW unexpected_view AS "
                "SELECT operation_id FROM operation_ledger"
            )
        finally:
            conn.close()
        from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
            SQLiteMonotonicReferenceOperationLedgerError,
        )
        with self.assertRaises(SQLiteMonotonicReferenceOperationLedgerError):
            SQLiteMonotonicReferenceOperationLedger(self.path)

    def test_not_submitted_can_advance_after_exact_request_is_submitted(self):
        not_submitted = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, not_submitted)
        self.ledger.put(self.request, unknown)
        self.assertEqual(self.ledger.get(self.request), unknown)

    def test_not_submitted_can_advance_directly_to_verified_conflict(self):
        not_submitted = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        conflict = self.response(ReferenceOperationStatus.CONFLICT)
        self.ledger.put(self.request, not_submitted)
        self.ledger.put(self.request, conflict)
        self.assertEqual(self.ledger.get(self.request), conflict)
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(self.request, not_submitted)

    def test_repeated_unknown_observation_is_idempotent(self):
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, unknown)
        self.assertEqual(self.ledger.put(self.request, unknown), unknown)
        self.assertEqual(self.ledger.get(self.request), unknown)

    def test_unknown_is_not_converted_to_not_submitted(self):
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        not_submitted = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        self.ledger.put(self.request, unknown)
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(self.request, not_submitted)
        self.assertEqual(self.ledger.get(self.request), unknown)


    def test_concurrent_verified_writes_and_all_read_apis_observe_valid_rows(self):
        second = SQLiteMonotonicReferenceOperationLedger(self.path)
        signer = EphemeralEd25519TestSigner(key_id="provider-concurrency")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        nonce_counter = iter(f"nonce-{index:04d}-" + "x" * 40 for index in range(1, 20))
        first_nonce = "nonce-0000-" + "x" * 40
        first_statement = build_reference_operation_status_statement(
            self.request, response, nonce=first_nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat(),
        )
        first_envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, first_statement)
        self.ledger.put_verified_response(
            self.request, response, first_envelope,
            expected_nonce=first_nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
            now=now,
        )
        barrier = Barrier(4)

        def signed_write():
            barrier.wait()
            for nonce in nonce_counter:
                statement = build_reference_operation_status_statement(
                    self.request, response, nonce=nonce,
                    issued_at=(now - timedelta(seconds=5)).isoformat(),
                    expires_at=(now + timedelta(seconds=20)).isoformat(),
                )
                envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
                second.put_verified_response(
                    self.request, response, envelope,
                    expected_nonce=nonce,
                    trusted_provider_public_key_b64=signer.public_key_b64,
                    expected_provider_key_id=signer.key_id,
                    now=now,
                )
            return "written"

        def read_status():
            barrier.wait()
            observed = []
            for _ in range(30):
                item = self.ledger.get(self.request)
                self.assertEqual(item.status, ReferenceOperationStatus.UNKNOWN)
                observed.append(item.status)
            return observed

        def read_envelope():
            barrier.wait()
            observed = []
            for _ in range(30):
                envelope = second.get_verification_envelope(self.request)
                self.assertEqual(envelope["key_id"], signer.key_id)
                observed.append(envelope["signature_b64"])
            return observed

        def read_history():
            barrier.wait()
            observed = []
            for _ in range(30):
                history = self.ledger.get_verification_history(self.request)
                self.assertTrue(history)
                self.assertTrue(all(
                    entry["response"]["status"] == ReferenceOperationStatus.UNKNOWN.value
                    for entry in history
                ))
                observed.append(len(history))
            return observed

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [
                pool.submit(signed_write),
                pool.submit(read_status),
                pool.submit(read_envelope),
                pool.submit(read_history),
            ]
            results = [future.result() for future in futures]
        self.assertEqual(results[0], "written")
        self.assertTrue(all(len(result) == 30 for result in results[1:]))
        final_history = self.ledger.get_verification_history(self.request)
        self.assertEqual(len(final_history), 20)
        self.assertEqual(
            self.ledger.get_verification_envelope(self.request),
            final_history[-1]["signature_envelope"],
        )


    def test_retained_signed_observation_reverifies_after_expiry_without_freshness_claim(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-retained")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="h" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        # The signed proof is expired relative to this later time, but historical
        # signature/binding verification remains possible and makes no freshness claim.
        verified = verify_retained_reference_operation_status_observation(
            response, self.request, envelope,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id,
        )
        self.assertEqual(verified, response)

    def test_retained_signed_observation_rejects_response_substitution(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-retained")
        signed_response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, signed_response, nonce="s" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        substituted = self.response(ReferenceOperationStatus.NOT_SUBMITTED)
        with self.assertRaises(ReferenceConflict):
            verify_retained_reference_operation_status_observation(
                substituted, self.request, envelope,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
            )

    def test_retained_signed_observation_rejects_untrusted_key(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-retained")
        other = EphemeralEd25519TestSigner(key_id="provider-other")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="u" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        with self.assertRaises(ReferenceAuthenticationRejected):
            verify_retained_reference_operation_status_observation(
                response, self.request, envelope,
                trusted_provider_public_key_b64=other.public_key_b64,
                expected_provider_key_id=other.key_id,
            )


    def test_batch_audit_verifies_each_retained_entry_and_reports_rejections(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-audit")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="a" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        response_data = {
            "operation_id": response.operation_id,
            "request_digest": response.request_digest,
            "status": response.status.value,
            "receipt": None,
            "resulting_record": None,
        }
        invalid_envelope = dict(envelope)
        invalid_envelope["signature_b64"] = "AAAA"
        report = audit_retained_reference_operation_status_history(
            self.request,
            [
                {"response": response_data, "signature_envelope": envelope},
                {"response": response_data, "signature_envelope": invalid_envelope},
            ],
            trusted_provider_keys={signer.key_id: signer.public_key_b64},
        )
        self.assertEqual(report.total, 2)
        self.assertEqual(report.verified, 1)
        self.assertEqual(report.rejected, 1)
        self.assertTrue(report.items[0].verified)
        self.assertFalse(report.items[1].verified)
        self.assertEqual(report.items[1].error, "ReferenceAuthenticationRejected")

    def test_batch_audit_rejects_status_regression_across_signed_observations(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-status-history")
        entries = []
        for status, nonce in (
            (ReferenceOperationStatus.UNKNOWN, "r" * 48),
            (ReferenceOperationStatus.NOT_SUBMITTED, "s" * 48),
        ):
            response = self.response(status)
            statement = build_reference_operation_status_statement(
                self.request, response, nonce=nonce,
                issued_at="2026-12-21T10:00:00+00:00",
                expires_at="2026-12-21T10:01:00+00:00",
            )
            envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
            response_data = {
                "operation_id": response.operation_id,
                "request_digest": response.request_digest,
                "status": response.status.value,
                "receipt": None,
                "resulting_record": None,
            }
            entries.append({"response": response_data, "signature_envelope": envelope})
        report = audit_retained_reference_operation_status_history(
            self.request, entries,
            trusted_provider_keys={signer.key_id: signer.public_key_b64},
        )
        self.assertEqual((report.total, report.verified, report.rejected), (2, 1, 1))
        self.assertTrue(report.items[0].verified)
        self.assertFalse(report.items[1].verified)
        self.assertEqual(report.items[1].error, "ReferenceConflict")

    def test_batch_audit_rejects_reused_nonce_after_signature_verification(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-duplicate-nonce")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="n" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        response_data = {
            "operation_id": response.operation_id,
            "request_digest": response.request_digest,
            "status": response.status.value,
            "receipt": None,
            "resulting_record": None,
        }
        entry = {"response": response_data, "signature_envelope": envelope}
        report = audit_retained_reference_operation_status_history(
            self.request, [entry, entry],
            trusted_provider_keys={signer.key_id: signer.public_key_b64},
        )
        self.assertEqual((report.total, report.verified, report.rejected), (2, 1, 1))
        self.assertTrue(report.items[0].verified)
        self.assertFalse(report.items[1].verified)
        self.assertEqual(report.items[1].error, "ReferenceMalformedResponse")


    def test_batch_audit_rejects_untrusted_key_without_aborting_report(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-untrusted-audit")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="b" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        response_data = {
            "operation_id": response.operation_id,
            "request_digest": response.request_digest,
            "status": response.status.value,
            "receipt": None,
            "resulting_record": None,
        }
        report = audit_retained_reference_operation_status_history(
            self.request,
            [{"response": response_data, "signature_envelope": envelope}],
            trusted_provider_keys={},
        )
        self.assertEqual((report.total, report.verified, report.rejected), (1, 0, 1))
        self.assertEqual(report.items[0].error, "ReferenceAuthenticationRejected")


    def test_audit_report_export_is_deterministic_and_binds_history(self):
        from jarvis_core.monotonic_reference import ReferenceRejected
        signer = EphemeralEd25519TestSigner(key_id="provider-export")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="e" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        response_data = {
            "operation_id": response.operation_id,
            "request_digest": response.request_digest,
            "status": response.status.value,
            "receipt": None,
            "resulting_record": None,
        }
        history = [{"response": response_data, "signature_envelope": envelope}]
        report = audit_retained_reference_operation_status_history(
            self.request, history,
            trusted_provider_keys={signer.key_id: signer.public_key_b64},
        )
        exported = export_retained_operation_status_audit_report(
            self.request, history, report,
        )
        repeated = export_retained_operation_status_audit_report(
            self.request, history, report,
        )
        self.assertEqual(exported, repeated)
        self.assertEqual(exported["schema_version"], "0.1")
        self.assertEqual(exported["total"], 1)
        self.assertEqual(exported["verified"], 1)
        self.assertTrue(exported["report_digest"].startswith("sha256:"))
        self.assertTrue(exported["history_digest"].startswith("sha256:"))
        self.assertNotIn("public_key", json.dumps(exported))
        changed_history = [dict(history[0])]
        changed_history[0]["response"] = dict(response_data, operation_id="different-operation")
        with self.assertRaises(ReferenceRejected):
            export_retained_operation_status_audit_report(
                self.request, changed_history, report,
            )

    def test_audit_report_export_rejects_forged_item_projection(self):
        from jarvis_core.monotonic_reference import (
            RetainedOperationStatusAuditItem, RetainedOperationStatusAuditReport,
            ReferenceRejected,
        )
        signer = EphemeralEd25519TestSigner(key_id="provider-forged-report")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="f" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        response_data = {
            "operation_id": response.operation_id,
            "request_digest": response.request_digest,
            "status": response.status.value,
            "receipt": None,
            "resulting_record": None,
        }
        history = [{"response": response_data, "signature_envelope": envelope}]
        forged = RetainedOperationStatusAuditReport(
            total=1, verified=1, rejected=0,
            items=(RetainedOperationStatusAuditItem(
                0, "different-operation", response.status.value,
                signer.key_id, True, None,
            ),),
        )
        with self.assertRaises(ReferenceRejected):
            export_retained_operation_status_audit_report(
                self.request, history, forged,
            )

    def test_audit_report_export_rejects_mismatched_report(self):
        from jarvis_core.monotonic_reference import (
            RetainedOperationStatusAuditReport, ReferenceRejected,
        )
        with self.assertRaises(ReferenceRejected):
            export_retained_operation_status_audit_report(
                self.request, [], RetainedOperationStatusAuditReport(
                    total=1, verified=0, rejected=1, items=(),
                ),
            )


    def test_exported_audit_report_verifier_checks_snapshot_and_digest(self):
        from jarvis_core.monotonic_reference import (
            ReferenceRejected, verify_retained_operation_status_audit_report,
        )
        from jarvis_core.provenance import sha256_digest
        signer = EphemeralEd25519TestSigner(key_id="provider-report-verify")
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        statement = build_reference_operation_status_statement(
            self.request, response, nonce="r" * 48,
            issued_at="2026-12-21T10:00:00+00:00",
            expires_at="2026-12-21T10:01:00+00:00",
        )
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        response_data = {
            "operation_id": response.operation_id,
            "request_digest": response.request_digest,
            "status": response.status.value,
            "receipt": None,
            "resulting_record": None,
        }
        history = [{"response": response_data, "signature_envelope": envelope}]
        audit = audit_retained_reference_operation_status_history(
            self.request, history,
            trusted_provider_keys={signer.key_id: signer.public_key_b64},
        )
        exported = export_retained_operation_status_audit_report(
            self.request, history, audit,
        )
        self.assertTrue(verify_retained_operation_status_audit_report(
            self.request, history, exported,
        ))

        changed_history = [dict(history[0])]
        changed_history[0]["response"] = dict(response_data, operation_id="changed")
        with self.assertRaises(ReferenceRejected):
            verify_retained_operation_status_audit_report(
                self.request, changed_history, exported,
            )

        forged = json.loads(json.dumps(exported))
        forged["items"][0]["status"] = "COMMITTED"
        body = dict(forged)
        body.pop("report_digest")
        forged["report_digest"] = sha256_digest(canonical_json(body).encode("utf-8"))
        with self.assertRaises(ReferenceRejected):
            verify_retained_operation_status_audit_report(
                self.request, history, forged,
            )

        damaged_digest = dict(exported, report_digest="sha256:" + "0" * 64)
        with self.assertRaises(ReferenceRejected):
            verify_retained_operation_status_audit_report(
                self.request, history, damaged_digest,
            )


    def test_persisted_history_audits_and_round_trips_exported_report(self):
        from jarvis_core.monotonic_reference import (
            verify_retained_operation_status_audit_report,
        )
        signer = EphemeralEd25519TestSigner(key_id="provider-persisted-audit")
        now = datetime.now(timezone.utc)
        responses = [
            self.response(ReferenceOperationStatus.UNKNOWN),
            ReferenceOperationStatusResponse(
                self.request.operation_id, self.request.request_digest,
                ReferenceOperationStatus.COMMITTED,
                ReferenceReceipt(
                    self.request.operation_id,
                    self.record.repository_instance_id,
                    None, 1, reference_record_digest(self.record),
                ),
                self.record,
            ),
        ]
        nonces = ["p" * 48, "c" * 48]
        for index, (response, nonce) in enumerate(zip(responses, nonces)):
            statement = build_reference_operation_status_statement(
                self.request, response, nonce=nonce,
                issued_at=(now - timedelta(seconds=5)).isoformat(),
                expires_at=(now + timedelta(seconds=20)).isoformat(),
            )
            envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )

        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        history = reopened.get_verification_history(self.request)
        self.assertEqual(len(history), 2)
        audit = audit_retained_reference_operation_status_history(
            self.request, history,
            trusted_provider_keys={signer.key_id: signer.public_key_b64},
        )
        self.assertEqual((audit.total, audit.verified, audit.rejected), (2, 2, 0))
        exported = export_retained_operation_status_audit_report(
            self.request, history, audit,
        )
        self.assertTrue(verify_retained_operation_status_audit_report(
            self.request, history, exported,
        ))


    def test_middle_history_deletion_is_not_detectable_by_local_sqlite_alone(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-history-gap")
        now = datetime.now(timezone.utc)
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        for index, nonce in enumerate(("h" * 48, "i" * 48, "j" * 48)):
            issued = now - timedelta(seconds=5-index)
            statement = build_reference_operation_status_statement(
                self.request, response, nonce=nonce,
                issued_at=issued.isoformat(),
                expires_at=(now + timedelta(seconds=30)).isoformat(),
            )
            envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
            self.ledger.put_verified_response(
                self.request, response, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=now,
            )

        with closing(sqlite3.connect(self.path)) as conn:
            with conn:
                raw = conn.execute(
                    "SELECT verification_history_json FROM operation_ledger WHERE operation_id=?",
                    (self.request.operation_id,),
                ).fetchone()[0]
                history = json.loads(raw)
                self.assertEqual(len(history), 3)
                del history[1]
                conn.execute(
                    "UPDATE operation_ledger SET verification_history_json=? WHERE operation_id=?",
                    (canonical_json(history), self.request.operation_id),
                )

        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        retained = reopened.get_verification_history(self.request)
        # Each surviving signature is valid and the current signed projection
        # still matches the final entry. Without an independently retained
        # sequence/head, local validation cannot infer the missing middle item.
        self.assertEqual(len(retained), 2)
        audit = audit_retained_reference_operation_status_history(
            self.request, retained,
            trusted_provider_keys={signer.key_id: signer.public_key_b64},
        )
        self.assertEqual((audit.total, audit.verified, audit.rejected), (2, 2, 0))


if __name__ == "__main__":
    unittest.main()
