import hashlib
import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import build_provider_source_locator
from jarvis_core.provider_dns_policy import validate_provider_dns_answers
from jarvis_core.provider_connection_pin import build_provider_connection_pin
from jarvis_core.provider_http_request_plan import build_provider_http_request_plan
from jarvis_core.provider_http_response import (
    ProviderHttpResponseError,
    ProviderTransportResponse,
    TlsPeerVerificationEvidence,
    validate_provider_http_response,
)


BODY = b"provider evidence exact bytes"
DIGEST = hashlib.sha256(BODY).hexdigest()
CERT = "a" * 64


def setup_plan():
    identity = ProviderEndpointIdentity.from_https_url(
        endpoint_id="provider-docs",
        provider_id="provider-main",
        endpoint_revision=3,
        url="https://docs.example.com/provider",
        tls_policy_id="tls-default",
        protocol_profile_id="evidence-source-v1",
        allowed_methods=frozenset({"GET"}),
    )
    locator = build_provider_source_locator(
        identity, "https://docs.example.com/provider/policy.txt"
    )
    dns = validate_provider_dns_answers(identity, locator, ("8.8.8.8",))
    pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
    return build_provider_http_request_plan(identity, locator, pin)


def response(headers=None, body=BODY, status=200, tls=None):
    return ProviderTransportResponse(
        status_code=status,
        headers=tuple(headers or (
            ("Content-Type", "text/plain"),
            ("Content-Length", str(len(body))),
            ("Content-Encoding", "identity"),
        )),
        body=body,
        tls_evidence=tls or TlsPeerVerificationEvidence(
            "docs.example.com", "TLSv1.3", CERT, True, True
        ),
    )


class ProviderHttpResponseTests(unittest.TestCase):
    def test_accepts_exact_200_identity_encoded_body_and_tls_metadata(self):
        plan = setup_plan()
        receipt = validate_provider_http_response(
            plan, response(), expected_media_type="text/plain", expected_sha256=DIGEST
        )
        self.assertEqual(receipt.body_sha256, DIGEST)
        self.assertEqual(receipt.body_size_bytes, len(BODY))
        self.assertEqual(receipt.tls_server_name, "docs.example.com")
        self.assertEqual(receipt.response_status, "http_response_policy_accepted")

    def test_rejects_redirects_and_non_200_status(self):
        plan = setup_plan()
        for status in (301, 302, 303, 307, 308, 204, 206, 400, 500):
            with self.subTest(status=status), self.assertRaises(ProviderHttpResponseError):
                validate_provider_http_response(
                    plan, response(status=status), expected_media_type="text/plain",
                    expected_sha256=DIGEST,
                )

    def test_rejects_wrong_or_duplicate_headers_and_cookie_redirect_headers(self):
        plan = setup_plan()
        cases = (
            (("Content-Type", "application/pdf"),),
            (("Content-Type", "text/plain"), ("content-type", "text/plain")),
            (("Content-Type", "text/plain"), ("Set-Cookie", "sid=x")),
            (("Content-Type", "text/plain"), ("Location", "https://evil.example")),
            (("Content-Type", "text/plain"), ("Content-Encoding", "gzip")),
            (("Content-Type", "text/plain"), ("Transfer-Encoding", "chunked")),
        )
        for headers in cases:
            with self.subTest(headers=headers), self.assertRaises(ProviderHttpResponseError):
                validate_provider_http_response(
                    plan, response(headers=headers), expected_media_type="text/plain",
                    expected_sha256=DIGEST,
                )

    def test_rejects_content_length_mismatch_and_malformed_length(self):
        plan = setup_plan()
        for value in ("999", "-1", "01", "1,1"):
            with self.subTest(value=value), self.assertRaises(ProviderHttpResponseError):
                validate_provider_http_response(
                    plan, response(headers=(("Content-Type", "text/plain"), ("Content-Length", value))),
                    expected_media_type="text/plain", expected_sha256=DIGEST,
                )

    def test_rejects_body_digest_media_type_and_empty_body_mismatch(self):
        plan = setup_plan()
        with self.assertRaisesRegex(ProviderHttpResponseError, "HTTP_BODY_DIGEST_MISMATCH"):
            validate_provider_http_response(
                plan, response(), expected_media_type="text/plain", expected_sha256="0" * 64
            )
        with self.assertRaises(ProviderHttpResponseError):
            validate_provider_http_response(
                plan, response(), expected_media_type="application/pdf", expected_sha256=DIGEST
            )
        with self.assertRaises(ProviderHttpResponseError):
            validate_provider_http_response(
                plan, response(body=b""), expected_media_type="text/plain",
                expected_sha256=hashlib.sha256(b"").hexdigest(),
            )

    def test_rejects_bad_tls_peer_claims_and_wrong_hostname(self):
        plan = setup_plan()
        wrong_host = TlsPeerVerificationEvidence("evil.example", "TLSv1.3", CERT, True, True)
        with self.assertRaisesRegex(ProviderHttpResponseError, "TLS_SERVER_NAME_MISMATCH"):
            validate_provider_http_response(
                plan, response(tls=wrong_host), expected_media_type="text/plain",
                expected_sha256=DIGEST,
            )
        for args in (
            ("docs.example.com", "TLSv1.1", CERT, True, True),
            ("docs.example.com", "TLSv1.3", CERT, False, True),
            ("docs.example.com", "TLSv1.3", CERT, True, False),
        ):
            with self.subTest(args=args), self.assertRaises(ProviderHttpResponseError):
                TlsPeerVerificationEvidence(*args)

    def test_receipt_is_immutable_and_does_not_claim_publisher_trust(self):
        plan = setup_plan()
        receipt = validate_provider_http_response(
            plan, response(), expected_media_type="text/plain", expected_sha256=DIGEST
        )
        with self.assertRaises(FrozenInstanceError):
            receipt.body_sha256 = "0" * 64
        self.assertNotEqual(receipt.response_status, "publisher_verified")

    def test_rejects_invalid_expected_metadata(self):
        plan = setup_plan()
        for media_type, digest in (("Text/Plain", DIGEST), ("text/plain; charset=utf-8", DIGEST),
                                   ("text/plain", "bad")):
            with self.subTest(media_type=media_type, digest=digest), self.assertRaises(ProviderHttpResponseError):
                validate_provider_http_response(
                    plan, response(), expected_media_type=media_type, expected_sha256=digest
                )


if __name__ == "__main__":
    unittest.main()
