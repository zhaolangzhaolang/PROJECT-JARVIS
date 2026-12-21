"""Contract-shape and response-binding tests for monotonic references."""
import unittest
from datetime import datetime, timedelta, timezone

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner
from jarvis_core.provenance import canonical_json

from jarvis_core.monotonic_reference import (
    MonotonicReference, MonotonicReferenceProvider, ReferenceReceipt,
    ReferenceConflict, ReferenceRejected, ReferenceAuthenticationRejected,
    ReferenceFreshnessRejected, ReferenceMalformedResponse, reference_record_digest,
    REFERENCE_FRESHNESS_DOMAIN, build_reference_freshness_statement,
    validate_reference_read, validate_reference_receipt,
    verify_reference_freshness, verify_reference_read_response,
    build_reference_read_statement,
    build_enrollment_request, build_compare_and_swap_request,
    validate_reference_receipt_for_request,
    ReferenceOperationStatus, ReferenceOperationStatusResponse,
    validate_operation_status_response,
    REFERENCE_OPERATION_STATUS_DOMAIN, build_reference_operation_status_statement,
    verify_reference_operation_status_response,
)

DIGEST = "sha256:" + "a" * 64


class FakeProvider:
    def read(self, *, repository_instance_id):
        return None

    def enroll(self, *, repository_instance_id, initial_record, operation_id):
        return ReferenceReceipt(operation_id, repository_instance_id, None, 1,
                                reference_record_digest(initial_record))

    def compare_and_swap(self, *, expected, replacement, operation_id):
        return ReferenceReceipt(operation_id, expected.repository_instance_id,
                                expected.generation, replacement.generation,
                                reference_record_digest(replacement))


class MonotonicReferenceContractTests(unittest.TestCase):
    def make_record(self, **changes):
        values = dict(repository_instance_id="repo-instance", generation=1,
                      head_sequence=0, head_digest=None, key_id="evidence-key",
                      key_fingerprint="sha256:" + "b" * 64)
        values.update(changes)
        return MonotonicReference(**values)

    def test_protocol_is_runtime_checkable(self):
        self.assertIsInstance(FakeProvider(), MonotonicReferenceProvider)

    def test_valid_record(self):
        self.assertEqual(self.make_record().generation, 1)

    def test_rejects_boolean_or_nonpositive_generation(self):
        for value in (True, False, 0, -1, 1.0, "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.make_record(generation=value)

    def test_rejects_invalid_sequence(self):
        for value in (True, -1, 1.5, "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.make_record(head_sequence=value)

    def test_rejects_malformed_digest(self):
        with self.assertRaisesRegex(ValueError, "head_digest"):
            self.make_record(head_digest="not-a-digest")

    def test_rejects_empty_repository_or_key_identity(self):
        for field in ("repository_instance_id", "key_id", "key_fingerprint"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.make_record(**{field: " "})

    def test_receipt_requires_exact_generation_increment(self):
        with self.assertRaisesRegex(ValueError, "generation transition"):
            ReferenceReceipt("op-1", "repo-instance", 4, 6, DIGEST)

    def test_enrollment_receipt_starts_at_generation_one(self):
        receipt = ReferenceReceipt("op-1", "repo-instance", None, 1, DIGEST)
        self.assertEqual(receipt.resulting_generation, 1)

    def test_cas_receipt_advances_exactly_one_generation(self):
        receipt = ReferenceReceipt("op-2", "repo-instance", 7, 8, DIGEST)
        self.assertEqual(receipt.prior_generation, 7)

    def test_valid_receipt_binds_exact_record_and_request(self):
        record = self.make_record()
        receipt = ReferenceReceipt("op-1", "repo-instance", None, 1,
                                   reference_record_digest(record))
        self.assertIs(validate_reference_receipt(
            receipt, operation_id="op-1",
            expected_repository_instance_id="repo-instance",
            prior_generation=None, resulting_record=record), receipt)

    def test_rejects_wrong_operation_id(self):
        record = self.make_record()
        receipt = ReferenceReceipt("wrong-op", "repo-instance", None, 1,
                                   reference_record_digest(record))
        with self.assertRaisesRegex(ReferenceRejected, "operation ID"):
            validate_reference_receipt(receipt, operation_id="op-1",
                expected_repository_instance_id="repo-instance",
                prior_generation=None, resulting_record=record)

    def test_rejects_cross_repository_receipt_and_record(self):
        record = self.make_record()
        receipt = ReferenceReceipt("op-1", "other-repo", None, 1,
                                   reference_record_digest(record))
        with self.assertRaisesRegex(ReferenceRejected, "repository scope"):
            validate_reference_receipt(receipt, operation_id="op-1",
                expected_repository_instance_id="repo-instance",
                prior_generation=None, resulting_record=record)

    def test_rejects_wrong_prior_generation(self):
        record = self.make_record()
        receipt = ReferenceReceipt("op-1", "repo-instance", 4, 5,
                                   reference_record_digest(record))
        with self.assertRaisesRegex(ReferenceRejected, "prior generation"):
            validate_reference_receipt(receipt, operation_id="op-1",
                expected_repository_instance_id="repo-instance",
                prior_generation=None, resulting_record=record)

    def test_rejects_receipt_for_different_record(self):
        record = self.make_record()
        receipt = ReferenceReceipt("op-1", "repo-instance", None, 1, DIGEST)
        with self.assertRaisesRegex(ReferenceRejected, "does not bind"):
            validate_reference_receipt(receipt, operation_id="op-1",
                expected_repository_instance_id="repo-instance",
                prior_generation=None, resulting_record=record)

    def test_rejects_cross_repository_result_record(self):
        record = self.make_record(repository_instance_id="other-repo")
        receipt = ReferenceReceipt("op-1", "repo-instance", None, 1,
                                   reference_record_digest(record))
        with self.assertRaisesRegex(ReferenceRejected, "resulting record repository"):
            validate_reference_receipt(receipt, operation_id="op-1",
                expected_repository_instance_id="repo-instance",
                prior_generation=None, resulting_record=record)


    def test_read_accepts_explicitly_unenrolled_state(self):
        self.assertIsNone(validate_reference_read(
            None, requested_repository_instance_id="repo-instance"))

    def test_read_rejects_absence_after_reference_was_observed(self):
        previous = self.make_record()
        with self.assertRaisesRegex(ReferenceConflict, "lost"):
            validate_reference_read(None,
                requested_repository_instance_id="repo-instance",
                previously_observed=previous)

    def test_read_rejects_cross_repository_result(self):
        with self.assertRaisesRegex(ReferenceRejected, "repository scope"):
            validate_reference_read(self.make_record(repository_instance_id="other"),
                requested_repository_instance_id="repo-instance")

    def test_read_rejects_previous_observation_from_another_repository(self):
        with self.assertRaisesRegex(ReferenceRejected, "previously observed"):
            validate_reference_read(self.make_record(),
                requested_repository_instance_id="repo-instance",
                previously_observed=self.make_record(repository_instance_id="other"))

    def test_read_rejects_generation_rollback(self):
        previous = self.make_record(generation=3)
        result = self.make_record(generation=2)
        with self.assertRaisesRegex(ReferenceConflict, "backwards"):
            validate_reference_read(result,
                requested_repository_instance_id="repo-instance",
                previously_observed=previous)

    def test_read_rejects_same_generation_with_different_contents(self):
        previous = self.make_record(generation=4)
        result = self.make_record(generation=4, head_sequence=1, head_digest=DIGEST)
        with self.assertRaisesRegex(ReferenceConflict, "without advancing"):
            validate_reference_read(result,
                requested_repository_instance_id="repo-instance",
                previously_observed=previous)

    def test_read_accepts_identical_same_generation(self):
        previous = self.make_record(generation=4)
        result = self.make_record(generation=4)
        self.assertEqual(validate_reference_read(result,
            requested_repository_instance_id="repo-instance",
            previously_observed=previous), previous)

    def test_read_returns_higher_generation_as_candidate(self):
        previous = self.make_record(generation=4)
        result = self.make_record(generation=5, head_sequence=2, head_digest=DIGEST)
        self.assertEqual(validate_reference_read(result,
            requested_repository_instance_id="repo-instance",
            previously_observed=previous), result)


    def make_freshness_proof(self, record, signer, *, nonce=None,
                             issued_at=None, expires_at=None):
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        nonce = nonce or ("n" * 48)
        issued_at = issued_at or (now - timedelta(seconds=5)).isoformat()
        expires_at = expires_at or (now + timedelta(seconds=20)).isoformat()
        message = build_reference_freshness_statement(
            record, nonce=nonce, issued_at=issued_at, expires_at=expires_at)
        return signer.sign(REFERENCE_FRESHNESS_DOMAIN, message), now, nonce

    def test_valid_nonce_bound_freshness_proof(self):
        record = self.make_record(generation=7, head_sequence=3, head_digest=DIGEST)
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, nonce = self.make_freshness_proof(record, signer)
        self.assertIs(verify_reference_freshness(
            record, envelope, expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id, now=now), record)

    def test_freshness_rejects_wrong_nonce(self):
        record = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, _ = self.make_freshness_proof(record, signer)
        with self.assertRaisesRegex(ReferenceFreshnessRejected, "nonce mismatch"):
            verify_reference_freshness(record, envelope,
                expected_nonce="x" * 48,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)

    def test_freshness_rejects_different_record(self):
        record = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, nonce = self.make_freshness_proof(record, signer)
        changed = self.make_record(head_sequence=1, head_digest=DIGEST)
        with self.assertRaisesRegex(ReferenceRejected, "exact record"):
            verify_reference_freshness(changed, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)

    def test_freshness_rejects_untrusted_provider_key(self):
        record = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        other = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, nonce = self.make_freshness_proof(record, signer)
        with self.assertRaisesRegex(ReferenceAuthenticationRejected, "signature is invalid"):
            verify_reference_freshness(record, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=other.public_key_b64,
                expected_provider_key_id=other.key_id, now=now)

    def test_freshness_rejects_expired_proof(self):
        record = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        envelope, _, nonce = self.make_freshness_proof(
            record, signer,
            issued_at=(now - timedelta(minutes=2)).isoformat(),
            expires_at=(now - timedelta(minutes=1)).isoformat())
        with self.assertRaisesRegex(ReferenceRejected, "not currently valid"):
            verify_reference_freshness(record, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)

    def test_freshness_rejects_future_issued_proof(self):
        record = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        envelope, _, nonce = self.make_freshness_proof(
            record, signer,
            issued_at=(now + timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat())
        with self.assertRaisesRegex(ReferenceRejected, "not currently valid"):
            verify_reference_freshness(record, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)

    def test_freshness_rejects_overlong_validity_window(self):
        record = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        envelope, _, nonce = self.make_freshness_proof(
            record, signer,
            issued_at=(now - timedelta(seconds=1)).isoformat(),
            expires_at=(now + timedelta(minutes=5)).isoformat())
        with self.assertRaisesRegex(ReferenceRejected, "validity window"):
            verify_reference_freshness(record, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)

    def test_freshness_requires_timezone_aware_core_time(self):
        record = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, _, nonce = self.make_freshness_proof(record, signer)
        with self.assertRaisesRegex(ReferenceRejected, "timezone-aware"):
            verify_reference_freshness(record, envelope,
                expected_nonce=nonce,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id,
                now=datetime(2026, 12, 21, 12, 0, 0))



    def make_read_proof(self, record, signer, *, nonce="r" * 48):
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        message = build_reference_read_statement(
            "repo-instance", record, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat())
        return signer.sign(REFERENCE_FRESHNESS_DOMAIN, message), now, nonce

    def test_signed_absence_is_accepted_only_with_valid_provider_proof(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, nonce = self.make_read_proof(None, signer)
        self.assertIsNone(verify_reference_read_response(
            None, envelope, requested_repository_instance_id="repo-instance",
            expected_nonce=nonce, trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id, now=now))

    def test_signed_present_response_binds_exact_record(self):
        record = self.make_record(generation=3, head_sequence=2, head_digest=DIGEST)
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, nonce = self.make_read_proof(record, signer)
        self.assertEqual(verify_reference_read_response(
            record, envelope, requested_repository_instance_id="repo-instance",
            expected_nonce=nonce, trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id, now=now), record)

    def test_signed_absence_after_prior_observation_is_conflict(self):
        previous = self.make_record()
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, nonce = self.make_read_proof(None, signer)
        with self.assertRaisesRegex(ReferenceConflict, "lost"):
            verify_reference_read_response(
                None, envelope, requested_repository_instance_id="repo-instance",
                expected_nonce=nonce, trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now,
                previously_observed=previous)

    def test_plain_absence_without_signed_envelope_is_rejected(self):
        with self.assertRaises(ReferenceRejected):
            verify_reference_read_response(
                None, {}, requested_repository_instance_id="repo-instance",
                expected_nonce="r" * 48, trusted_provider_public_key_b64="invalid",
                expected_provider_key_id="provider-key",
                now=datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc))

    def test_read_proof_rejects_wrong_nonce_and_untrusted_key(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        envelope, now, nonce = self.make_read_proof(None, signer)
        with self.assertRaisesRegex(ReferenceRejected, "nonce mismatch"):
            verify_reference_read_response(
                None, envelope, requested_repository_instance_id="repo-instance",
                expected_nonce="x" * 48, trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)
        other = EphemeralEd25519TestSigner(key_id="provider-key")
        with self.assertRaisesRegex(ReferenceRejected, "signature is invalid"):
            verify_reference_read_response(
                None, envelope, requested_repository_instance_id="repo-instance",
                expected_nonce=nonce, trusted_provider_public_key_b64=other.public_key_b64,
                expected_provider_key_id=other.key_id, now=now)

    def test_read_proof_rejects_record_scope_mismatch(self):
        record = self.make_record(repository_instance_id="another-repo")
        with self.assertRaisesRegex(ReferenceRejected, "repository scope"):
            build_reference_read_statement(
                "repo-instance", record, nonce="r" * 48,
                issued_at="2026-12-21T11:59:55+00:00",
                expires_at="2026-12-21T12:00:20+00:00")

    def test_read_proof_rejects_malformed_nonce_length(self):
        with self.assertRaisesRegex(ReferenceRejected, "nonce"):
            build_reference_read_statement(
                "repo-instance", None, nonce="short",
                issued_at="2026-12-21T11:59:55+00:00",
                expires_at="2026-12-21T12:00:20+00:00")


    def test_failure_categories_preserve_common_rejection_base(self):
        self.assertTrue(issubclass(ReferenceAuthenticationRejected, ReferenceRejected))
        self.assertTrue(issubclass(ReferenceFreshnessRejected, ReferenceRejected))
        self.assertTrue(issubclass(ReferenceMalformedResponse, ReferenceRejected))

    def test_malformed_signed_read_is_classified_separately(self):
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        envelope = signer.sign(REFERENCE_FRESHNESS_DOMAIN, b"{}")
        with self.assertRaises(ReferenceMalformedResponse):
            verify_reference_read_response(
                None, envelope, requested_repository_instance_id="repo-instance",
                expected_nonce="r" * 48, trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)


    def test_signed_present_response_rejects_cross_repository_record(self):
        foreign = self.make_record(repository_instance_id="other-repo")
        signer = EphemeralEd25519TestSigner(key_id="provider-key")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        statement = {
            "schema_version": "0.1", "status": "present",
            "repository_instance_id": "repo-instance",
            "record_generation": foreign.generation,
            "record_digest": reference_record_digest(foreign),
            "nonce": "r" * 48,
            "issued_at": (now - timedelta(seconds=5)).isoformat(),
            "expires_at": (now + timedelta(seconds=20)).isoformat(),
        }
        envelope = signer.sign(
            REFERENCE_FRESHNESS_DOMAIN,
            canonical_json(statement).encode("utf-8"))
        with self.assertRaisesRegex(ReferenceRejected, "record repository scope"):
            verify_reference_read_response(
                foreign, envelope, requested_repository_instance_id="repo-instance",
                expected_nonce="r" * 48,
                trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)


    def test_enrollment_request_binds_exact_generation_one_record(self):
        initial = self.make_record(generation=1)
        request = build_enrollment_request(initial, operation_id="enroll-1")
        self.assertEqual(request.operation, "enroll")
        self.assertIsNone(request.prior_generation)
        self.assertIsNone(request.expected_record_digest)
        self.assertEqual(request.resulting_record_digest, reference_record_digest(initial))

    def test_enrollment_request_rejects_non_initial_generation(self):
        with self.assertRaises(ReferenceRejected):
            build_enrollment_request(self.make_record(generation=2), operation_id="enroll-2")

    def test_cas_request_binds_complete_expected_and_replacement_records(self):
        expected = self.make_record(generation=4)
        replacement = self.make_record(generation=5, head_sequence=3, head_digest=DIGEST)
        request = build_compare_and_swap_request(expected, replacement, operation_id="cas-1")
        self.assertEqual(request.prior_generation, 4)
        self.assertEqual(request.expected_record_digest, reference_record_digest(expected))
        self.assertEqual(request.resulting_record_digest, reference_record_digest(replacement))

    def test_cas_request_rejects_scope_and_generation_mismatch(self):
        expected = self.make_record(generation=4)
        with self.assertRaises(ReferenceRejected):
            build_compare_and_swap_request(expected,
                self.make_record(repository_instance_id="other", generation=5), operation_id="cas-2")
        with self.assertRaises(ReferenceRejected):
            build_compare_and_swap_request(expected, self.make_record(generation=6), operation_id="cas-3")

    def test_operation_idempotency_digest_changes_with_request_content(self):
        expected = self.make_record(generation=4)
        replacement = self.make_record(generation=5, head_sequence=3, head_digest=DIGEST)
        first = build_compare_and_swap_request(expected, replacement, operation_id="same-id")
        same = build_compare_and_swap_request(expected, replacement, operation_id="same-id")
        changed = build_compare_and_swap_request(expected,
            self.make_record(generation=5, head_sequence=4, head_digest=DIGEST), operation_id="same-id")
        self.assertEqual(first.request_digest, same.request_digest)
        self.assertNotEqual(first.request_digest, changed.request_digest)

    def test_receipt_validation_binds_exact_operation_request(self):
        expected = self.make_record(generation=4)
        replacement = self.make_record(generation=5, head_sequence=3, head_digest=DIGEST)
        request = build_compare_and_swap_request(expected, replacement, operation_id="cas-4")
        receipt = ReferenceReceipt("cas-4", "repo-instance", 4, 5,
                                   reference_record_digest(replacement))
        self.assertIs(validate_reference_receipt_for_request(
            receipt, request, resulting_record=replacement), receipt)
        altered = self.make_record(generation=5, head_sequence=8, head_digest=DIGEST)
        with self.assertRaises(ReferenceRejected):
            validate_reference_receipt_for_request(receipt, request, resulting_record=altered)


    def test_operation_status_unknown_and_not_submitted_bind_same_request(self):
        request = build_enrollment_request(self.make_record(), operation_id="enroll-status")
        for status in (ReferenceOperationStatus.UNKNOWN, ReferenceOperationStatus.NOT_SUBMITTED):
            response = ReferenceOperationStatusResponse(
                request.operation_id, request.request_digest, status)
            self.assertIs(validate_operation_status_response(response, request), response)

    def test_operation_status_committed_requires_exact_receipt_and_record(self):
        record = self.make_record()
        request = build_enrollment_request(record, operation_id="enroll-committed")
        receipt = ReferenceReceipt("enroll-committed", "repo-instance", None, 1,
                                   reference_record_digest(record))
        response = ReferenceOperationStatusResponse(
            request.operation_id, request.request_digest,
            ReferenceOperationStatus.COMMITTED, receipt, record)
        self.assertIs(validate_operation_status_response(response, request), response)

    def test_operation_status_rejects_reused_id_with_changed_request(self):
        record = self.make_record()
        request = build_enrollment_request(record, operation_id="same-operation")
        changed_record = self.make_record(key_id="different-key")
        changed = build_enrollment_request(changed_record, operation_id="same-operation")
        response = ReferenceOperationStatusResponse(
            request.operation_id, request.request_digest, ReferenceOperationStatus.UNKNOWN)
        with self.assertRaises(ReferenceConflict):
            validate_operation_status_response(response, changed)

    def test_operation_status_rejects_wrong_operation_id(self):
        request = build_enrollment_request(self.make_record(), operation_id="expected-id")
        response = ReferenceOperationStatusResponse(
            "other-id", request.request_digest, ReferenceOperationStatus.UNKNOWN)
        with self.assertRaises(ReferenceRejected):
            validate_operation_status_response(response, request)

    def test_operation_status_rejects_commit_evidence_for_unknown_state(self):
        record = self.make_record()
        receipt = ReferenceReceipt("enroll-state", "repo-instance", None, 1,
                                   reference_record_digest(record))
        with self.assertRaises(ValueError):
            ReferenceOperationStatusResponse(
                "enroll-state", DIGEST, ReferenceOperationStatus.UNKNOWN, receipt, record)

    def test_operation_status_committed_rejects_receipt_for_different_result(self):
        record = self.make_record()
        request = build_enrollment_request(record, operation_id="enroll-wrong-result")
        altered = self.make_record(key_id="other-key")
        receipt = ReferenceReceipt("enroll-wrong-result", "repo-instance", None, 1,
                                   reference_record_digest(altered))
        response = ReferenceOperationStatusResponse(
            request.operation_id, request.request_digest,
            ReferenceOperationStatus.COMMITTED, receipt, altered)
        with self.assertRaises(ReferenceRejected):
            validate_operation_status_response(response, request)


    def test_signed_operation_status_unknown_is_bound_and_verified(self):
        signer = EphemeralEd25519TestSigner(key_id="status-provider")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        request = build_enrollment_request(self.make_record(), operation_id="signed-unknown")
        response = ReferenceOperationStatusResponse(request.operation_id, request.request_digest, ReferenceOperationStatus.UNKNOWN)
        nonce = "n" * 48
        statement = build_reference_operation_status_statement(
            request, response, nonce=nonce,
            issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat())
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
        self.assertIs(verify_reference_operation_status_response(
            response, request, envelope, expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id, now=now), response)

    def test_signed_operation_status_committed_binds_receipt_and_record(self):
        signer = EphemeralEd25519TestSigner(key_id="status-provider")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        record = self.make_record()
        request = build_enrollment_request(record, operation_id="signed-commit")
        receipt = ReferenceReceipt(request.operation_id, "repo-instance", None, 1, reference_record_digest(record))
        response = ReferenceOperationStatusResponse(request.operation_id, request.request_digest, ReferenceOperationStatus.COMMITTED, receipt, record)
        nonce = "c" * 48
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, build_reference_operation_status_statement(
            request, response, nonce=nonce, issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat()))
        self.assertIs(verify_reference_operation_status_response(
            response, request, envelope, expected_nonce=nonce,
            trusted_provider_public_key_b64=signer.public_key_b64,
            expected_provider_key_id=signer.key_id, now=now), response)

    def test_signed_operation_status_rejects_wrong_nonce_and_untrusted_key(self):
        signer = EphemeralEd25519TestSigner(key_id="status-provider")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        request = build_enrollment_request(self.make_record(), operation_id="signed-reject")
        response = ReferenceOperationStatusResponse(request.operation_id, request.request_digest, ReferenceOperationStatus.NOT_SUBMITTED)
        nonce = "x" * 48
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, build_reference_operation_status_statement(
            request, response, nonce=nonce, issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat()))
        args = dict(expected_nonce=nonce, trusted_provider_public_key_b64=signer.public_key_b64,
                    expected_provider_key_id=signer.key_id, now=now)
        with self.assertRaises(ReferenceFreshnessRejected):
            verify_reference_operation_status_response(response, request, envelope, **{**args, "expected_nonce": "y" * 48})
        other = EphemeralEd25519TestSigner(key_id="other-provider")
        with self.assertRaises(ReferenceAuthenticationRejected):
            verify_reference_operation_status_response(response, request, envelope,
                **{**args, "trusted_provider_public_key_b64": other.public_key_b64, "expected_provider_key_id": other.key_id})

    def test_signed_operation_status_rejects_changed_response_and_expired_proof(self):
        signer = EphemeralEd25519TestSigner(key_id="status-provider")
        now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        request = build_enrollment_request(self.make_record(), operation_id="signed-expired")
        response = ReferenceOperationStatusResponse(request.operation_id, request.request_digest, ReferenceOperationStatus.UNKNOWN)
        nonce = "z" * 48
        envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, build_reference_operation_status_statement(
            request, response, nonce=nonce, issued_at=(now - timedelta(seconds=90)).isoformat(),
            expires_at=(now - timedelta(seconds=30)).isoformat()))
        with self.assertRaises(ReferenceFreshnessRejected):
            verify_reference_operation_status_response(response, request, envelope,
                expected_nonce=nonce, trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)
        changed = ReferenceOperationStatusResponse(request.operation_id, request.request_digest, ReferenceOperationStatus.CONFLICT)
        valid_env = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, build_reference_operation_status_statement(
            request, response, nonce=nonce, issued_at=(now - timedelta(seconds=5)).isoformat(),
            expires_at=(now + timedelta(seconds=20)).isoformat()))
        with self.assertRaises(ReferenceMalformedResponse):
            verify_reference_operation_status_response(changed, request, valid_env,
                expected_nonce=nonce, trusted_provider_public_key_b64=signer.public_key_b64,
                expected_provider_key_id=signer.key_id, now=now)

\nif __name__ == "__main__":
    unittest.main()
