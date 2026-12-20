import unittest
from dataclasses import FrozenInstanceError, replace

from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import build_provider_source_locator
from jarvis_core.provider_dns_policy import validate_provider_dns_answers
from jarvis_core.provider_connection_pin import build_provider_connection_pin
from jarvis_core.provider_http_request_plan import (
    CONNECT_TIMEOUT_SECONDS,
    MAX_RESPONSE_BYTES,
    READ_TIMEOUT_SECONDS,
    TOTAL_TIMEOUT_SECONDS,
    ProviderHttpRequestPlan,
    ProviderHttpRequestPlanError,
    build_provider_http_request_plan,
)


def setup_all(methods=frozenset({"GET", "HEAD"}), url="https://docs.example.com/provider"):
    identity = ProviderEndpointIdentity.from_https_url(
        endpoint_id="provider-docs",
        provider_id="provider-main",
        endpoint_revision=3,
        url=url,
        tls_policy_id="tls-default",
        protocol_profile_id="evidence-source-v1",
        allowed_methods=methods,
    )
    locator = build_provider_source_locator(
        identity, identity.canonical_url + "/policy.pdf"
    )
    dns = validate_provider_dns_answers(identity, locator, ("8.8.8.8",))
    pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
    return identity, locator, pin


class ProviderHttpRequestPlanTests(unittest.TestCase):
    def test_builds_exact_get_request_with_hostname_and_pinned_ip(self):
        identity, locator, pin = setup_all()
        plan = build_provider_http_request_plan(identity, locator, pin)
        self.assertEqual(plan.method, "GET")
        self.assertEqual(plan.request_target, "/provider/policy.pdf")
        self.assertEqual(plan.connect_address, "8.8.8.8")
        self.assertEqual(plan.tls_server_name, "docs.example.com")
        self.assertEqual(plan.http_authority, "docs.example.com")
        self.assertEqual(plan.body, b"")
        self.assertFalse(plan.follow_redirects)
        self.assertFalse(plan.allow_cookies)
        self.assertFalse(plan.forward_credentials)
        self.assertFalse(plan.use_proxy)
        self.assertEqual(plan.max_response_bytes, MAX_RESPONSE_BYTES)

    def test_head_requires_explicit_endpoint_permission(self):
        identity, locator, pin = setup_all()
        plan = build_provider_http_request_plan(identity, locator, pin, method="HEAD")
        self.assertEqual(plan.method, "HEAD")

    def test_rejects_methods_not_allowed_by_endpoint_or_source_policy(self):
        identity, locator, pin = setup_all(frozenset({"POST"}))
        for method in ("GET", "HEAD", "POST", "PUT", "DELETE"):
            with self.subTest(method=method), self.assertRaises(ProviderHttpRequestPlanError):
                build_provider_http_request_plan(identity, locator, pin, method=method)

    def test_rejects_binding_mismatch(self):
        identity, locator, pin = setup_all()
        other, _, _ = setup_all(url="https://other.example.com/provider")
        with self.assertRaisesRegex(ProviderHttpRequestPlanError, "REQUEST_BINDING_MISMATCH"):
            build_provider_http_request_plan(other, locator, pin)

    def test_plan_is_immutable(self):
        identity, locator, pin = setup_all()
        plan = build_provider_http_request_plan(identity, locator, pin)
        with self.assertRaises(FrozenInstanceError):
            plan.connect_address = "1.1.1.1"

    def test_direct_construction_rejects_redirect_cookie_credentials_proxy(self):
        identity, locator, pin = setup_all()
        plan = build_provider_http_request_plan(identity, locator, pin)
        for field in ("follow_redirects", "allow_cookies", "forward_credentials", "use_proxy"):
            with self.subTest(field=field), self.assertRaises(ProviderHttpRequestPlanError):
                replace(plan, **{field: True})

    def test_direct_construction_rejects_body_headers_and_limits(self):
        identity, locator, pin = setup_all()
        plan = build_provider_http_request_plan(identity, locator, pin)
        for changes in (
            {"body": b"unexpected"},
            {"headers": (("Authorization", "secret"),)},
            {"content_encoding": "gzip"},
            {"max_response_bytes": MAX_RESPONSE_BYTES + 1},
            {"connect_timeout_seconds": CONNECT_TIMEOUT_SECONDS + 1},
            {"read_timeout_seconds": READ_TIMEOUT_SECONDS + 1},
            {"total_timeout_seconds": TOTAL_TIMEOUT_SECONDS + 1},
        ):
            with self.subTest(changes=changes), self.assertRaises(ProviderHttpRequestPlanError):
                replace(plan, **changes)

    def test_direct_construction_rejects_request_target_injection(self):
        identity, locator, pin = setup_all()
        plan = build_provider_http_request_plan(identity, locator, pin)
        for target in ("/path?x=1", "/path#frag", "//evil/path", "/a\\b", "/a\r\nHost:evil"):
            with self.subTest(target=target), self.assertRaises(ProviderHttpRequestPlanError):
                replace(plan, request_target=target)


if __name__ == "__main__":
    unittest.main()
