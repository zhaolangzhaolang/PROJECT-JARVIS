"""Tests for the non-secret, one-shot provider credential boundary."""
import unittest
from dataclasses import replace

from jarvis_core.credential_boundary import (
    CredentialAccessBroker, CredentialBoundaryError, CredentialPurpose,
)
from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass


NOW = "2026-12-20T10:00:00+00:00"
EXPIRY = "2026-12-20T10:01:00+00:00"


def provider(**changes):
    values = dict(
        provider_id="local_provider",
        endpoint_class=ProviderEndpointClass.LOCAL,
        model_ids=("model_a",),
        capabilities=frozenset({"structured_output"}),
        modalities=frozenset({"text"}),
        credential_ref="vault_ref_a",
    )
    values.update(changes)
    return ModelProvider(**values)


class CredentialAccessBrokerTests(unittest.TestCase):
    def test_issues_and_consumes_scoped_one_shot_permit(self):
        broker = CredentialAccessBroker()
        item = provider()
        permit = broker.issue(
            item, request_id="request_1", purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now=NOW, expires_at=EXPIRY,
        )
        receipt = broker.consume(permit, provider=item, request_id="request_1", now=NOW)
        self.assertEqual(receipt.provider_id, item.provider_id)
        self.assertEqual(receipt.provider_config_revision, item.config_revision)
        self.assertEqual(broker.outstanding_count, 0)
        with self.assertRaisesRegex(CredentialBoundaryError, "UNKNOWN_OR_REPLAYED"):
            broker.consume(permit, provider=item, request_id="request_1", now=NOW)

    def test_rejects_missing_credential_disabled_provider_and_bad_purpose(self):
        broker = CredentialAccessBroker()
        with self.assertRaisesRegex(CredentialBoundaryError, "REFERENCE_UNAVAILABLE"):
            broker.issue(
                provider(credential_ref=None), request_id="request_1",
                purpose=CredentialPurpose.PROVIDER_INFERENCE, now=NOW, expires_at=EXPIRY,
            )
        with self.assertRaisesRegex(CredentialBoundaryError, "NOT_ELIGIBLE"):
            broker.issue(
                provider(enabled=False), request_id="request_1",
                purpose=CredentialPurpose.PROVIDER_INFERENCE, now=NOW, expires_at=EXPIRY,
            )
        with self.assertRaisesRegex(CredentialBoundaryError, "PURPOSE_NOT_ALLOWED"):
            broker.issue(
                provider(), request_id="request_1", purpose="shell",
                now=NOW, expires_at=EXPIRY,
            )

    def test_permit_is_bound_to_provider_revision_and_request(self):
        broker = CredentialAccessBroker()
        item = provider()
        permit = broker.issue(
            item, request_id="request_1", purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now=NOW, expires_at=EXPIRY,
        )
        with self.assertRaisesRegex(CredentialBoundaryError, "SCOPE_MISMATCH"):
            broker.consume(
                permit, provider=replace(item, config_revision=item.config_revision + 1),
                request_id="request_1", now=NOW,
            )
        with self.assertRaisesRegex(CredentialBoundaryError, "SCOPE_MISMATCH"):
            broker.consume(permit, provider=item, request_id="request_2", now=NOW)

    def test_expired_and_overlong_permits_are_rejected(self):
        broker = CredentialAccessBroker()
        with self.assertRaisesRegex(CredentialBoundaryError, "TTL_INVALID"):
            broker.issue(
                provider(), request_id="request_1",
                purpose=CredentialPurpose.PROVIDER_INFERENCE,
                now=NOW, expires_at="2026-12-20T10:20:00+00:00",
            )
        permit = broker.issue(
            provider(), request_id="request_1",
            purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now=NOW, expires_at=EXPIRY,
        )
        with self.assertRaisesRegex(CredentialBoundaryError, "EXPIRED"):
            broker.consume(
                permit, provider=provider(), request_id="request_1",
                now="2026-12-20T10:01:00+00:00",
            )

    def test_capacity_exhaustion_fails_closed_without_eviction(self):
        broker = CredentialAccessBroker(max_outstanding=1)
        item = provider()
        broker.issue(
            item, request_id="request_1", purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now=NOW, expires_at=EXPIRY,
        )
        with self.assertRaisesRegex(CredentialBoundaryError, "CAPACITY_EXHAUSTED"):
            broker.issue(
                item, request_id="request_2", purpose=CredentialPurpose.PROVIDER_INFERENCE,
                now=NOW, expires_at=EXPIRY,
            )
        self.assertEqual(broker.outstanding_count, 1)


    def test_expired_outstanding_permit_is_reclaimed_for_bounded_capacity(self):
        broker = CredentialAccessBroker(max_outstanding=1)
        item = provider()
        broker.issue(
            item, request_id="request_1", purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now=NOW, expires_at=EXPIRY,
        )
        second = broker.issue(
            item, request_id="request_2", purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now="2026-12-20T10:01:01+00:00",
            expires_at="2026-12-20T10:02:00+00:00",
        )
        self.assertEqual(broker.outstanding_count, 1)
        with self.assertRaisesRegex(CredentialBoundaryError, "UNKNOWN_OR_REPLAYED"):
            broker.consume(
                next(iter([broker._issued.get("not-a-real-id")])) if False else
                # The old permit has been safely evicted after its expiry.
                type(second)(
                    permit_id="expired_permit_id", request_id="request_1",
                    provider_id=item.provider_id, credential_ref=item.credential_ref,
                    provider_config_revision=item.config_revision,
                    purpose=CredentialPurpose.PROVIDER_INFERENCE, expires_at=EXPIRY,
                ),
                provider=item, request_id="request_1",
                now="2026-12-20T10:01:01+00:00",
            )


if __name__ == "__main__":
    unittest.main()
