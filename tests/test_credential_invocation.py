"""Concurrency and fail-closed tests for Core-owned credential invocation."""
import threading
import time
import unittest

from jarvis_core.credential_audit import (
    CredentialAuditError, CredentialAuditLedger, CredentialAuditOperation,
)
from jarvis_core.credential_boundary import CredentialAccessBroker, CredentialPurpose
from jarvis_core.credential_invocation import CoreCredentialInvoker, CredentialInvocationError
from jarvis_core.credential_provisioning import CredentialBindingRegistry, CredentialProvisioningError
from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass
from jarvis_core.windows_credential_manager import (
    CredentialStoreIdentity, WindowsCredentialManagerAdapter,
)


class Verifier:
    def consume_confirmation(self, confirmation_id, *, provider_id, credential_ref):
        return True


class FakeNative:
    def __init__(self):
        self.identity = CredentialStoreIdentity("S-1-test", "session-1")
        self.values = {"PROJECT-JARVIS/Provider/provider_a": bytearray(b"secret-value")}
        self.read_count = 0
        self.read_started = threading.Event()
        self.allow_read = threading.Event()
        self.block_read = False

    def current_identity(self):
        return self.identity

    def write_generic(self, target, secret, *, expected_identity):
        self.values[target] = bytearray(secret)

    def read_generic(self, target, *, expected_identity):
        self.read_count += 1
        self.read_started.set()
        if self.block_read:
            if not self.allow_read.wait(3):
                raise RuntimeError("test read timeout")
        value = self.values.get(target)
        return None if value is None else bytearray(value)

    def delete_generic(self, target, *, expected_identity):
        self.values.pop(target, None)


def make_provider(**changes):
    values = dict(
        provider_id="provider_a",
        endpoint_class=ProviderEndpointClass.LOCAL,
        model_ids=("model_a",),
        capabilities=frozenset({"structured_output"}),
        modalities=frozenset({"text"}),
        credential_ref="vault_handle_a",
        config_revision=4,
    )
    values.update(changes)
    return ModelProvider(**values)


class CommitFailLedger(CredentialAuditLedger):
    def commit(self, reservation, **kwargs):
        raise CredentialAuditError("injected commit failure")


class CoreCredentialInvocationTests(unittest.TestCase):
    def setUp(self):
        self.provider = make_provider()
        self.bindings = CredentialBindingRegistry(Verifier())
        self.binding = self.bindings.bind(
            self.provider, credential_ref="vault_handle_a", confirmation_id="confirm_1"
        ).bindings[0]
        self.broker = CredentialAccessBroker()
        self.native = FakeNative()
        self.store = WindowsCredentialManagerAdapter(self.native, platform_name="nt")
        self.audit = CredentialAuditLedger(capacity=8)
        self.invoker = CoreCredentialInvoker(
            self.broker, self.bindings, self.store, self.audit
        )

    def permit(self, request_id="request_1"):
        return self.broker.issue(
            self.provider, request_id=request_id,
            purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now="2026-12-20T10:00:00+00:00",
            expires_at="2026-12-20T10:01:00+00:00",
            binding_revision=self.binding.binding_revision,
        )

    def invoke(self, permit, operation=lambda view: len(view)):
        return self.invoker.invoke(
            self.provider, permit, request_id="request_1",
            now="2026-12-20T10:00:10+00:00", operation=operation,
        )

    def test_core_invoker_issues_permit_from_pinned_binding(self):
        permit = self.invoker.issue_permit(
            self.provider, request_id="request_1",
            now="2026-12-20T10:00:00+00:00", ttl_seconds=45,
        )
        self.assertEqual(permit.provider_id, "provider_a")
        self.assertEqual(permit.credential_ref, "vault_handle_a")
        self.assertEqual(permit.provider_config_revision, 4)
        self.assertEqual(permit.binding_revision, self.binding.binding_revision)
        self.assertEqual(permit.expires_at, "2026-12-20T10:00:45+00:00")
        self.assertEqual(self.broker.outstanding_count, 1)

    def test_permit_issue_rejects_wrong_binding_and_external_time_shape(self):
        wrong = make_provider(credential_ref="vault_handle_other")
        with self.assertRaisesRegex(CredentialInvocationError, "BINDING_SCOPE_MISMATCH"):
            self.invoker.issue_permit(
                wrong, request_id="request_1",
                now="2026-12-20T10:00:00+00:00",
            )
        with self.assertRaisesRegex(CredentialInvocationError, "TTL_INVALID"):
            self.invoker.issue_permit(
                self.provider, request_id="request_1",
                now="2026-12-20T10:00:00+00:00", ttl_seconds=121,
            )
        self.assertEqual(self.broker.outstanding_count, 0)

    def test_success_returns_only_callback_result_and_wipes_retained_view(self):
        retained = []
        result = self.invoke(self.permit(), lambda view: (retained.append(view), len(view))[1])
        self.assertEqual(result, len(b"secret-value"))
        self.assertEqual(bytes(retained[0]), bytes(len(b"secret-value")))
        self.assertEqual(self.audit.snapshot[0].outcome_code, "AUTHORIZED_READ")
        self.assertEqual(self.audit.outstanding_reservations, 0)

    def test_revoke_first_blocks_read_and_callback(self):
        self.bindings.revoke("provider_a")
        called = []
        with self.assertRaisesRegex(CredentialInvocationError, "BINDING_UNAVAILABLE"):
            self.invoke(self.permit(), lambda view: called.append(True))
        self.assertEqual(self.native.read_count, 0)
        self.assertEqual(called, [])

    def test_invoke_first_holds_binding_lock_until_callback_and_wipe(self):
        entered = threading.Event()
        release = threading.Event()
        revoked = threading.Event()
        result = []
        permit = self.permit()

        def operation(view):
            self.assertEqual(bytes(view), b"secret-value")
            entered.set()
            self.assertTrue(release.wait(3))
            return "ok"

        worker = threading.Thread(target=lambda: result.append(self.invoke(permit, operation)))
        worker.start()
        self.assertTrue(entered.wait(3))

        def revoke():
            self.bindings.revoke("provider_a")
            revoked.set()

        revoker = threading.Thread(target=revoke)
        revoker.start()
        time.sleep(0.05)
        self.assertFalse(revoked.is_set(), "revoke must wait for scoped use")
        release.set()
        worker.join(3)
        revoker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(revoker.is_alive())
        self.assertTrue(revoked.is_set())
        self.assertEqual(result, ["ok"])

    def test_rebind_waits_for_blocked_native_read_and_scoped_use(self):
        self.native.block_read = True
        permit = self.permit()
        invoked = []
        invoke_thread = threading.Thread(
            target=lambda: invoked.append(self.invoke(permit, lambda view: (bytes(view) == b"secret-value")))
        )
        invoke_thread.start()
        self.assertTrue(self.native.read_started.wait(3))

        rebound = threading.Event()

        def rebind():
            self.bindings.bind(
                self.provider, credential_ref="vault_handle_b",
                confirmation_id="confirm_2",
            )
            rebound.set()

        rebind_thread = threading.Thread(target=rebind)
        rebind_thread.start()
        time.sleep(0.05)
        self.assertFalse(rebound.is_set(), "rebind must wait while native read/use is scoped")
        self.native.allow_read.set()
        invoke_thread.join(3)
        rebind_thread.join(3)
        self.assertFalse(invoke_thread.is_alive())
        self.assertFalse(rebind_thread.is_alive())
        self.assertTrue(rebound.is_set())
        self.assertEqual(invoked, [True])
        self.assertEqual(self.bindings.get("provider_a").credential_ref, "vault_handle_b")

    def test_callback_cannot_reentrantly_revoke_pinned_binding(self):
        def attempt_revoke(view):
            try:
                self.bindings.revoke("provider_a")
            except CredentialProvisioningError as exc:
                return exc.code
            return "unexpected"

        self.assertEqual(self.invoke(self.permit(), attempt_revoke), "CREDENTIAL_BINDING_BUSY")
        self.assertIsNotNone(self.bindings.get("provider_a"))

    def test_callback_failure_wipes_and_releases_binding_lock(self):
        retained = []

        def fail(view):
            retained.append(view)
            raise RuntimeError("sensitive exception text")

        with self.assertRaisesRegex(CredentialInvocationError, "OPERATION_FAILED"):
            self.invoke(self.permit(), fail)
        self.assertEqual(bytes(retained[0]), bytes(len(b"secret-value")))
        self.bindings.revoke("provider_a")
        self.assertEqual(self.audit.snapshot[0].outcome_code, "AUTHORIZED_READ")

    def test_audit_capacity_exhaustion_blocks_native_read(self):
        full = CredentialAuditLedger(capacity=1)
        full.append(
            request_id="prior_request", provider_id="provider_a",
            provider_config_revision=4, binding_revision=self.binding.binding_revision,
            operation=CredentialAuditOperation.READ,
            event_timestamp="2026-12-20T09:00:00+00:00",
            outcome_code="AUTHORIZED_READ",
        )
        invoker = CoreCredentialInvoker(self.broker, self.bindings, self.store, full)
        with self.assertRaisesRegex(CredentialInvocationError, "AUDIT_UNAVAILABLE"):
            invoker.invoke(
                self.provider, self.permit(), request_id="request_1",
                now="2026-12-20T10:00:10+00:00", operation=lambda view: "never",
            )
        self.assertEqual(self.native.read_count, 0)

    def test_audit_commit_failure_wipes_and_blocks_callback(self):
        failing = CommitFailLedger(capacity=2)
        invoker = CoreCredentialInvoker(self.broker, self.bindings, self.store, failing)
        called = []
        with self.assertRaisesRegex(CredentialInvocationError, "INVOCATION_FAILED|AUDIT_COMMIT_FAILED"):
            invoker.invoke(
                self.provider, self.permit(), request_id="request_1",
                now="2026-12-20T10:00:10+00:00",
                operation=lambda view: called.append(True),
            )
        self.assertEqual(self.native.read_count, 1)
        self.assertEqual(called, [])

    def test_scope_mismatch_blocks_read(self):
        permit = self.permit()
        wrong = make_provider(config_revision=5)
        with self.assertRaisesRegex(CredentialInvocationError, "SCOPE_MISMATCH"):
            self.invoker.invoke(
                wrong, permit, request_id="request_1",
                now="2026-12-20T10:00:10+00:00", operation=lambda view: None,
            )
        self.assertEqual(self.native.read_count, 0)

    def test_nested_borrowed_view_cannot_escape_in_callback_result(self):
        with self.assertRaisesRegex(CredentialInvocationError, "RESULT_UNSAFE"):
            self.invoke(self.permit(), lambda view: ("result", (view,)))
        self.assertEqual(self.audit.snapshot[0].outcome_code, "AUTHORIZED_READ")

    def test_repeated_concurrent_invoke_and_revoke_has_no_deadlock(self):
        failures = []
        start = threading.Barrier(3)

        def invoke_many():
            start.wait()
            for index in range(40):
                binding = self.bindings.get("provider_a")
                if binding is None:
                    continue
                permit = self.broker.issue(
                    self.provider, request_id=f"stress_{index}",
                    purpose=CredentialPurpose.PROVIDER_INFERENCE,
                    now="2026-12-20T10:00:00+00:00",
                    expires_at="2026-12-20T10:01:00+00:00",
                    binding_revision=binding.binding_revision,
                )
                try:
                    self.invoker.invoke(
                        self.provider, permit, request_id=f"stress_{index}",
                        now="2026-12-20T10:00:10+00:00",
                        operation=lambda view: "ok",
                    )
                except CredentialInvocationError:
                    pass
                except Exception as exc:
                    failures.append(type(exc).__name__)

        def mutate_many():
            start.wait()
            for index in range(40):
                try:
                    self.bindings.revoke("provider_a")
                except CredentialProvisioningError:
                    pass
                try:
                    self.bindings.bind(
                        self.provider, credential_ref="vault_handle_a",
                        confirmation_id=f"confirm_{index}",
                    )
                except CredentialProvisioningError:
                    pass

        threads = [
            threading.Thread(target=invoke_many),
            threading.Thread(target=mutate_many),
        ]
        for thread in threads:
            thread.start()
        start.wait()
        for thread in threads:
            thread.join(5)
        self.assertTrue(all(not thread.is_alive() for thread in threads), "lock ordering deadlocked")
        self.assertEqual(failures, [])

    def test_async_or_generator_operation_is_rejected(self):
        def generator_operation(view):
            yield bytes(view)
        with self.assertRaisesRegex(CredentialInvocationError, "MUST_BE_SYNCHRONOUS"):
            self.invoke(self.permit(), generator_operation)
        self.assertEqual(self.native.read_count, 1)


if __name__ == "__main__":
    unittest.main()
