"""Tests for explicit JARVIS Core runtime dependency composition."""
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from jarvis_core.configuration import CoreConfiguration
from jarvis_core.core_clock import CoreClock
from jarvis_core.lifecycle import CoreState
from jarvis_core.module_lifecycle import ModuleLifecycleAdapter, ModuleRuntimeState
from jarvis_core.task_scheduler import TaskScheduleRequest
from jarvis_core.sqlite_store import SQLiteTaskRepository
from jarvis_core.runtime_composition import (
    CoreRuntimeComposition, RuntimeCompositionError,
)
from jarvis_core.trusted_launch import LaunchEvent, LaunchState


def _stable_core_clock():
    wall = datetime(2026, 12, 20, tzinfo=timezone.utc)
    ticks = iter(range(1, 1_000_000))
    return CoreClock(
        _wall_source=lambda: wall,
        _monotonic_source=lambda: next(ticks) * 1_000_000,
    )


class RuntimeCompositionTests(unittest.TestCase):
    def test_composes_explicit_paths_and_starts_readiness_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "jarvis.db"
            policy = root / "policy.json"
            policy.write_text(json.dumps({"require_approval_for_all": True}), encoding="utf-8")
            from jarvis_core.runtime import initialize_database
            initialize_database(database)
            runtime = CoreRuntimeComposition.from_explicit_paths(
                database_path=database, policy_path=policy
            )
            result = runtime.start(correlation_id="runtime_001")
            self.assertEqual(result.snapshot.state, CoreState.READY)
            self.assertEqual(runtime.snapshot.launch_state, LaunchState.STOPPED)
            self.assertFalse(runtime.snapshot.process_session_created)
            self.assertTrue(result.events)

    def test_missing_readiness_input_degrades_without_implicit_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "missing.db"
            policy = root / "policy.json"
            policy.write_text("{}", encoding="utf-8")
            runtime = CoreRuntimeComposition.from_explicit_paths(
                database_path=database, policy_path=policy
            )
            result = runtime.start(correlation_id="runtime_002")
            self.assertEqual(result.snapshot.state, CoreState.DEGRADED)
            self.assertFalse(database.exists())
            self.assertEqual(runtime.snapshot.launch_state, LaunchState.STOPPED)

    def test_invalid_policy_fails_composition_before_startup(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.json"
            policy.write_text('{"unsupported": true}', encoding="utf-8")
            with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CONFIGURATION_INVALID"):
                CoreRuntimeComposition.from_explicit_paths(
                    database_path=Path(directory) / "db.sqlite",
                    policy_path=policy,
                )

    def test_session_creation_requires_core_ready(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            runtime.create_process_session_supervisor()

    def test_session_creation_requires_separate_executable_trust(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_003")
        self.assertEqual(runtime.snapshot.core.state, CoreState.READY)
        self.assertEqual(runtime.snapshot.launch_state, LaunchState.STOPPED)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_EXECUTABLE_NOT_TRUSTED"):
            runtime.create_process_session_supervisor()

    def test_session_creation_only_after_trust_and_only_once(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_004")
        coordinator = runtime.launch_coordinator
        coordinator.advance(LaunchEvent.BEGIN)
        coordinator.advance(LaunchEvent.INSTALLATION_VERIFIED)
        coordinator.advance(LaunchEvent.EXECUTABLE_VERIFIED)
        session = runtime.create_process_session_supervisor()
        self.assertIsNotNone(session)
        self.assertTrue(runtime.snapshot.process_session_created)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_SESSION_ALREADY_CREATED"):
            runtime.create_process_session_supervisor()

    def test_core_stop_refuses_live_process_session(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_005")
        coordinator = runtime.launch_coordinator
        coordinator.advance(LaunchEvent.BEGIN)
        coordinator.advance(LaunchEvent.INSTALLATION_VERIFIED)
        coordinator.advance(LaunchEvent.EXECUTABLE_VERIFIED)
        session = runtime.create_process_session_supervisor()
        session.record_process_created(4242)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_PROCESS_SESSION_NOT_CLOSED"):
            runtime.stop()

    def test_core_stop_refuses_even_unstarted_created_session(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_008")
        coordinator = runtime.launch_coordinator
        coordinator.advance(LaunchEvent.BEGIN)
        coordinator.advance(LaunchEvent.INSTALLATION_VERIFIED)
        coordinator.advance(LaunchEvent.EXECUTABLE_VERIFIED)
        runtime.create_process_session_supervisor()
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_PROCESS_SESSION_NOT_CLOSED"):
            runtime.stop()

    def test_stop_after_readiness_only_is_explicit_and_restartable(self):
        runtime = CoreRuntimeComposition({"database": lambda: True}, _core_clock=_stable_core_clock())
        runtime.start(correlation_id="runtime_006")
        self.assertEqual(runtime.stop().state, CoreState.STOPPED)
        self.assertEqual(
            runtime.start(correlation_id="runtime_007").snapshot.state,
            CoreState.READY,
        )

    def test_composition_exposes_plan_without_activating_optional_modules(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        plan = runtime.module_startup_plan(("model_router",))
        names = tuple(item.name for item in plan.ordered_modules)
        self.assertIn("model_router", names)
        self.assertIn("policy", names)
        self.assertNotIn("skill_runtime", names)
        self.assertNotIn("desktop_shell", names)
        self.assertEqual(runtime.snapshot.core.state, CoreState.STOPPED)
        self.assertFalse(runtime.snapshot.process_session_created)

    def test_from_configuration_binds_paths_and_optional_plan(self):
        import json
        import tempfile
        from pathlib import Path
        from jarvis_core.runtime import initialize_database
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "jarvis.sqlite"
            policy = root / "policy.json"
            initialize_database(database)
            policy.write_text(json.dumps({"require_approval_for_all": True}), encoding="utf-8")
            config = CoreConfiguration.from_mapping({
                "database_path": str(database),
                "policy_path": str(policy),
                "optional_modules": ["model_router"],
                "max_background_workers": 0,
            })
            runtime = CoreRuntimeComposition.from_configuration(config)
            self.assertIs(runtime.configuration, config)
            names = tuple(item.name for item in runtime.module_startup_plan().ordered_modules)
            self.assertIn("model_router", names)
            self.assertNotIn("skill_runtime", names)
            self.assertEqual(runtime.snapshot.core.state, CoreState.STOPPED)
            self.assertEqual(runtime.start(correlation_id="runtime_config_001").snapshot.state, CoreState.READY)

    def test_core_shutdown_refuses_to_drop_queued_scheduler_work(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_scheduler_002")
        scheduler = runtime.task_scheduler
        scheduler.submit(TaskScheduleRequest("queued-task", 10, 32))
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_TASK_SCHEDULER_NOT_DRAINED"):
            runtime.stop()
        claim = scheduler.claim_next()
        scheduler.acknowledge_stopped(task_id=claim.task_id, claim=claim, stopped=True)
        self.assertEqual(runtime.stop().state, CoreState.STOPPED)

    def test_runtime_owns_one_core_clock_and_checks_it_during_readiness(self):
        runtime = CoreRuntimeComposition({"database": lambda: True}, _core_clock=_stable_core_clock())
        clock = runtime.core_clock
        self.assertIs(runtime.core_clock, clock)
        result = runtime.start(correlation_id="runtime_clock_001")
        self.assertEqual(result.snapshot.state, CoreState.READY)
        self.assertTrue(clock.health.value == "healthy")
        self.assertTrue(any(
            event.get("details", {}).get("check_name") == "core_clock"
            for event in result.events
        ))
        runtime.stop()

    def test_task_coordinator_is_created_only_after_core_ready(self):
        runtime = CoreRuntimeComposition({"database": lambda: True}, _core_clock=_stable_core_clock())
        connection = sqlite3.connect(":memory:", isolation_level=None)
        repository = SQLiteTaskRepository(connection)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            runtime.create_task_coordinator(repository)
        runtime.start(correlation_id="runtime_coordinator_001")
        coordinator = runtime.create_task_coordinator(repository)
        self.assertIsNotNone(coordinator)
        self.assertIs(coordinator._clock.__self__, runtime)
        self.assertEqual(coordinator._clock.__name__, "_read_core_utc")
        self.assertTrue(runtime.core_clock.health.value == "healthy")
        self.assertTrue(coordinator._clock().endswith("Z"))
        dispatcher = runtime.create_dispatcher(repository)
        self.assertIsNotNone(dispatcher)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_DISPATCHER_ALREADY_CREATED"):
            runtime.create_dispatcher(repository)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_TASK_COORDINATOR_ALREADY_CREATED"):
            runtime.create_task_coordinator(repository)
        runtime.stop()
        connection.close()

    def test_task_scheduler_is_core_owned_and_shares_resource_governor(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            _ = runtime.task_scheduler
        runtime.start(correlation_id="runtime_scheduler_001")
        scheduler = runtime.task_scheduler
        scheduler.submit(TaskScheduleRequest("scheduled-task", 50, 256))
        claim = scheduler.claim_next()
        self.assertEqual(claim.task_id, "scheduled-task")
        self.assertEqual(runtime.resource_governor.snapshot.active_workers, 1)
        scheduler.acknowledge_stopped(
            task_id=claim.task_id, claim=claim, stopped=True
        )
        self.assertEqual(runtime.resource_governor.snapshot.active_workers, 0)
        self.assertIs(runtime.task_scheduler, scheduler)

    def test_module_lifecycle_health_and_resource_governor_are_explicit(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            runtime.create_module_lifecycle_manager({})
        runtime.start(correlation_id="runtime_modules_001")
        plan = runtime.module_startup_plan(("model_router",))
        adapters = {
            spec.name: ModuleLifecycleAdapter(
                start=lambda: True, stop=lambda: True, health_check=lambda: True
            )
            for spec in plan.ordered_modules
        }
        manager = runtime.create_module_lifecycle_manager(
            adapters, ("model_router",)
        )
        self.assertEqual(manager.start().state, ModuleRuntimeState.RUNNING)
        health = runtime.module_health_monitor().check_once()
        self.assertTrue(all(item.healthy for item in health.results))
        governor = runtime.resource_governor
        lease = governor.reserve("model_router", memory_mb=256)
        self.assertEqual(governor.snapshot.active_workers, 1)
        governor.release(lease)
        self.assertEqual(governor.snapshot.active_workers, 0)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_MODULE_MANAGER_ALREADY_CREATED"):
            runtime.create_module_lifecycle_manager(adapters, ("model_router",))

    def test_core_stop_shuts_down_modules_before_readiness(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_modules_002")
        plan = runtime.module_startup_plan()
        events = []
        adapters = {
            spec.name: ModuleLifecycleAdapter(
                start=lambda n=spec.name: events.append(("start", n)) is None and True,
                stop=lambda n=spec.name: events.append(("stop", n)) is None and True,
                health_check=lambda: True,
            )
            for spec in plan.ordered_modules
        }
        manager = runtime.create_module_lifecycle_manager(adapters)
        manager.start()
        expected_order = tuple(manager.snapshot.started_order)
        runtime.stop()
        stop_names = [name for action, name in events if action == "stop"]
        self.assertEqual(stop_names, list(reversed(expected_order)))
        self.assertEqual(runtime.snapshot.core.state, CoreState.STOPPED)

    def test_core_stop_refuses_when_module_teardown_fails(self):
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_modules_003")
        plan = runtime.module_startup_plan()
        adapters = {
            spec.name: ModuleLifecycleAdapter(
                start=lambda: True,
                stop=(lambda n=spec.name: n != "audit"),
                health_check=lambda: True,
            )
            for spec in plan.ordered_modules
        }
        manager = runtime.create_module_lifecycle_manager(adapters)
        manager.start()
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_MODULE_SHUTDOWN_INCOMPLETE"):
            runtime.stop()
        self.assertEqual(runtime.snapshot.core.state, CoreState.READY)
        self.assertEqual(manager.snapshot.state, ModuleRuntimeState.DEGRADED)

    def test_runtime_inference_is_core_owned_and_ready_gated(self):
        from jarvis_core.inference_request_builder import UntrustedInferenceMessage
        from jarvis_core.provider_inference import FakeProviderAdapter, InferenceResponse
        from jarvis_core.provider_routing import (
            DataClassification, ModelProvider, ModelRouteRequest, ProviderEndpointClass,
        )
        from jarvis_core.structured_response_validator import (
            ResponseField, StructuredResponseSchema,
        )

        runtime = CoreRuntimeComposition({"database": lambda: True}, _core_clock=_stable_core_clock())
        provider = ModelProvider(
            "fake-local", ProviderEndpointClass.TEST, ("fake-model",),
            frozenset({"structured_output"}), frozenset({"text"}),
        )
        runtime.register_model_provider(provider)
        self.assertEqual(runtime.provider_registry_snapshot.revision, 1)
        response = InferenceResponse(
            "runtime-inference-001", "fake-local", "fake-model",
            '{"answer":"Core runtime connected"}', "stop",
            "2026-12-20T11:59:01Z", "2026-12-20T11:59:02Z",
        )
        adapter = FakeProviderAdapter(response)
        kwargs = dict(
            adapters={"fake-local": adapter},
            route_request=ModelRouteRequest(
                "fake-model", "text", frozenset({"structured_output"}),
                DataClassification.PUBLIC,
            ),
            request_id="runtime-inference-001",
            deadline="2026-12-20T12:00:00Z",
            max_output_bytes=1024,
            schema=StructuredResponseSchema(
                "jarvis.reply.v1", (ResponseField("answer", "string"),)
            ),
            messages=(UntrustedInferenceMessage("user", "Hello"),),
        )
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            runtime.run_inference(**kwargs)
        self.assertEqual(adapter.calls, 0)

        runtime.start(correlation_id="runtime_inference_001")
        result = runtime.run_inference(**kwargs)
        self.assertEqual(result.envelope.route.provider_id, "fake-local")
        self.assertEqual(
            result.validated_response.data["answer"], "Core runtime connected"
        )
        self.assertEqual(adapter.calls, 1)
        audit = runtime.inference_audit_snapshot
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0].outcome_code, "SUCCESS")
        self.assertEqual(audit[0].provider_id, "fake-local")
        self.assertEqual(audit[0].input_bytes, len("Hello".encode("utf-8")))
        self.assertNotIn("Hello", repr(audit[0]))
        self.assertNotIn("Core runtime connected", repr(audit[0]))
        with self.assertRaisesRegex(
            RuntimeCompositionError, "REGISTRATION_REQUIRES_STOPPED"
        ):
            runtime.register_model_provider(provider)
        runtime.stop()

    def test_runtime_inference_rejects_unregistered_provider_without_adapter_call(self):
        from jarvis_core.inference_request_builder import UntrustedInferenceMessage
        from jarvis_core.provider_inference import FakeProviderAdapter, InferenceResponse
        from jarvis_core.provider_routing import (
            DataClassification, ModelRouteRequest,
        )
        from jarvis_core.structured_response_validator import (
            ResponseField, StructuredResponseSchema,
        )

        runtime = CoreRuntimeComposition({"database": lambda: True}, _core_clock=_stable_core_clock())
        adapter = FakeProviderAdapter(InferenceResponse(
            "runtime-inference-002", "not-registered", "fake-model",
            '{"answer":"must not run"}', "stop",
            "2026-12-20T11:59:01Z", "2026-12-20T11:59:02Z",
        ))
        runtime.start(correlation_id="runtime_inference_002")
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_INFERENCE_FAILED"):
            runtime.run_inference(
                adapters={"not-registered": adapter},
                route_request=ModelRouteRequest(
                    "fake-model", "text", frozenset({"structured_output"}),
                    DataClassification.PUBLIC,
                ),
                request_id="runtime-inference-002",
                deadline="2026-12-20T12:00:00Z",
                max_output_bytes=1024,
                schema=StructuredResponseSchema(
                    "jarvis.reply.v1", (ResponseField("answer", "string"),)
                ),
                messages=(UntrustedInferenceMessage("user", "Hello"),),
            )
        self.assertEqual(adapter.calls, 0)
        audit = runtime.inference_audit_snapshot
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0].outcome_code, "RUNTIME_INFERENCE_FAILED")
        self.assertIsNone(audit[0].provider_id)
        runtime.stop()

    def test_caller_supplied_canonical_approval_facades_fail_closed(self):
        from jarvis_core.approval_review import ApprovalReviewEnvelope
        from jarvis_core.sqlite_store import SQLiteTaskRepository

        runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=_stable_core_clock()
        )
        repository = object.__new__(SQLiteTaskRepository)
        runtime._task_repository = repository
        envelope = object.__new__(ApprovalReviewEnvelope)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            runtime.build_echo_approval_review(
                approval_id="approval_1", canonical_input=object()
            )
        runtime.start(correlation_id="runtime_approval_review_clock_001")
        with self.assertRaisesRegex(
            RuntimeCompositionError, "RUNTIME_APPROVAL_SOURCE_REQUIRED"
        ):
            runtime.build_echo_approval_review(
                approval_id="approval_1", canonical_input=object()
            )
        with self.assertRaisesRegex(
            RuntimeCompositionError, "RUNTIME_APPROVAL_SOURCE_REQUIRED"
        ):
            runtime.verify_echo_approval_review_current(
                envelope=envelope, canonical_input=object()
            )
        runtime.stop()

    def test_source_bound_approval_review_facades_use_runtime_clock(self):
        from unittest.mock import patch
        from jarvis_core.approval_review import ApprovalReviewEnvelope
        from jarvis_core.sqlite_store import SQLiteTaskRepository

        runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=_stable_core_clock()
        )
        repository = object.__new__(SQLiteTaskRepository)
        runtime._task_repository = repository
        envelope = object.__new__(ApprovalReviewEnvelope)
        with patch(
            "jarvis_core.runtime_composition.build_echo_approval_review_from_step",
            return_value=envelope,
        ) as build, patch(
            "jarvis_core.runtime_composition.verify_echo_approval_review_from_step_is_current"
        ) as verify:
            with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
                runtime.build_echo_approval_review_for_step(
                    approval_id="approval_1", task_id="task_1", step_id="step_1"
                )
            runtime.start(correlation_id="runtime_approval_review_source_001")
            self.assertIs(
                runtime.build_echo_approval_review_for_step(
                    approval_id="approval_1", task_id="task_1", step_id="step_1"
                ),
                envelope,
            )
            self.assertEqual(
                build.call_args.kwargs["now"], "2026-12-20T00:00:00.000000Z"
            )
            runtime.verify_echo_approval_review_for_step_current(
                envelope=envelope, task_id="task_1", step_id="step_1"
            )
            self.assertEqual(
                verify.call_args.kwargs["now"], "2026-12-20T00:00:00.000000Z"
            )
            with self.assertRaises(TypeError):
                runtime.build_echo_approval_review_for_step(
                    approval_id="approval_1", task_id="task_1",
                    step_id="step_1", now="1999-01-01T00:00:00Z",
                )
            runtime.stop()

    def test_credential_permit_issuance_uses_registry_and_core_clock(self):
        from unittest.mock import patch
        from jarvis_core.credential_invocation import CoreCredentialInvoker
        from jarvis_core.credential_boundary import CredentialAccessPermit, CredentialPurpose
        from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass

        runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=_stable_core_clock()
        )
        invoker = object.__new__(CoreCredentialInvoker)
        runtime.configure_credential_invoker(invoker)
        provider = ModelProvider(
            "provider_a", ProviderEndpointClass.LOCAL, ("model_a",),
            frozenset({"structured_output"}), frozenset({"text"}),
            credential_ref="vault_handle_a", config_revision=4,
        )
        runtime.register_model_provider(provider)
        issued = CredentialAccessPermit(
            "permit-fixture", "request_credential_002", "provider_a",
            "vault_handle_a", 4, CredentialPurpose.PROVIDER_INFERENCE,
            "2026-12-20T00:01:00+00:00", 9,
        )
        with patch.object(invoker, "issue_permit", return_value=issued) as issue:
            with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
                runtime.issue_credential_permit(
                    "provider_a", request_id="request_credential_002"
                )
            runtime.start(correlation_id="runtime_credential_issue_001")
            result = runtime.issue_credential_permit(
                "provider_a", request_id="request_credential_002", ttl_seconds=30
            )
            self.assertIs(result, issued)
            self.assertEqual(issue.call_args.args, (provider,))
            self.assertEqual(
                issue.call_args.kwargs,
                {
                    "request_id": "request_credential_002",
                    "now": "2026-12-20T00:00:00.000000Z",
                    "ttl_seconds": 30,
                },
            )
            with self.assertRaises(TypeError):
                runtime.issue_credential_permit(
                    "provider_a", request_id="request_credential_002",
                    now="1999-01-01T00:00:00Z",
                )
            with self.assertRaisesRegex(RuntimeCompositionError, "PROVIDER_NOT_FOUND"):
                runtime.issue_credential_permit(
                    "missing_provider", request_id="request_credential_002"
                )
            runtime.stop()

    def test_credential_invocation_uses_only_runtime_core_clock_time(self):
        from unittest.mock import patch
        from jarvis_core.credential_invocation import CoreCredentialInvoker
        from jarvis_core.credential_boundary import CredentialAccessPermit, CredentialPurpose
        from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass

        runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=_stable_core_clock()
        )
        invoker = object.__new__(CoreCredentialInvoker)
        runtime.configure_credential_invoker(invoker)
        provider = ModelProvider(
            "provider_a", ProviderEndpointClass.LOCAL, ("model_a",),
            frozenset({"structured_output"}), frozenset({"text"}),
            credential_ref="vault_handle_a", config_revision=4,
        )
        permit = CredentialAccessPermit(
            "permit-fixture", "request_credential_001", "provider_a",
            "vault_handle_a", 4, CredentialPurpose.PROVIDER_INFERENCE,
            "2026-12-20T00:01:00.000000Z", 1,
        )
        with patch.object(invoker, "invoke", return_value="safe-result") as invoke:
            with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
                runtime.invoke_credential_operation(
                    provider, permit, request_id="request_credential_001",
                    operation=lambda view: "unused",
                )
            runtime.start(correlation_id="runtime_credential_clock_001")
            result = runtime.invoke_credential_operation(
                provider, permit, request_id="request_credential_001",
                operation=lambda view: "unused",
            )
            self.assertEqual(result, "safe-result")
            self.assertEqual(
                invoke.call_args.kwargs["now"], "2026-12-20T00:00:00.000000Z"
            )
            self.assertEqual(invoke.call_args.args, (provider, permit))
            with self.assertRaises(TypeError):
                runtime.invoke_credential_operation(
                    provider, permit, request_id="request_credential_001",
                    operation=lambda view: "unused",
                    now="1999-01-01T00:00:00Z",
                )
            runtime.stop()

    def test_owner_authentication_uses_only_runtime_core_clock_time(self):
        from unittest.mock import patch

        runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=_stable_core_clock()
        )
        connection = sqlite3.connect(":memory:")
        repository = SQLiteTaskRepository(connection)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            runtime.create_owner_authentication_service(repository)
        runtime.start(correlation_id="runtime_owner_auth_clock_001")
        runtime.create_owner_authentication_service(repository)
        service = runtime._owner_authentication_service
        audit = {
            "actor_type": "core", "actor_id": "jarvis-core",
            "action": "owner.auth.challenge.issue", "timestamp": "1999-01-01T00:00:00Z",
        }
        with patch.object(service, "issue_challenge", return_value={"challenge_id": "challenge-fixture"}) as issue:
            result = runtime.issue_owner_auth_challenge(owner_id="owner-fixture", audit=audit)
            self.assertEqual(result["challenge_id"], "challenge-fixture")
            self.assertEqual(issue.call_args.kwargs["now"], "2026-12-20T00:00:00.000000Z")
            self.assertEqual(issue.call_args.kwargs["audit"]["timestamp"], issue.call_args.kwargs["now"])
        with patch.object(service, "authenticate", return_value="principal-fixture") as authenticate:
            result = runtime.authenticate_owner(
                challenge_id="challenge-fixture", signature_b64="signature-fixture",
                audit={"timestamp": "1999-01-01T00:00:00Z"},
            )
            self.assertEqual(result, "principal-fixture")
            self.assertEqual(authenticate.call_args.kwargs["now"], "2026-12-20T00:00:00.000000Z")
            self.assertEqual(authenticate.call_args.kwargs["audit"]["timestamp"], authenticate.call_args.kwargs["now"])
        runtime.stop()
        connection.close()

    def test_artifact_ingestion_uses_only_runtime_core_clock_time(self):
        from unittest.mock import patch

        runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=_stable_core_clock()
        )
        connection = sqlite3.connect(":memory:")
        repository = SQLiteTaskRepository(connection)
        arguments = dict(
            package=b"bounded-test-package",
            signed_statement={"fixture": "untrusted"},
            signature_b64="fixture-signature",
            provenance_id="provenance-runtime-001",
            verifier_id="jarvis-core",
            verifier_version="0.1.0",
            actor_id="owner-fixture",
            audit={"action": "skill.provenance.ingest", "timestamp": "1999-01-01T00:00:00Z"},
        )
        with patch.object(
            repository, "ingest_verified_skill_artifact", return_value={"status": "staged"}
        ) as ingest:
            with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
                runtime.ingest_verified_skill_artifact(repository, **arguments)
            runtime.start(correlation_id="runtime_artifact_clock_001")
            result = runtime.ingest_verified_skill_artifact(repository, **arguments)
            self.assertEqual(result, {"status": "staged"})
            kwargs = ingest.call_args.kwargs
            self.assertEqual(kwargs["now"], "2026-12-20T00:00:00.000000Z")
            self.assertEqual(kwargs["audit"]["timestamp"], kwargs["now"])
            self.assertNotEqual(kwargs["audit"]["timestamp"], arguments["audit"]["timestamp"])
            self.assertNotIn("now", arguments)
            runtime.stop()
        connection.close()

    def test_configured_resource_budget_is_used_without_starting_workers(self):
        config = CoreConfiguration.from_mapping({
            "database_path": "db.sqlite", "policy_path": "policy.json",
            "max_background_workers": 0, "max_memory_mb": 768,
        })
        runtime = CoreRuntimeComposition({"database": lambda: True}, configuration=config)
        governor = runtime.resource_governor
        self.assertEqual(governor.snapshot.max_workers, 0)
        self.assertEqual(governor.snapshot.max_memory_mb, 768)
        self.assertEqual(governor.snapshot.active_workers, 0)


    def test_startup_recovery_gate_runs_before_core_becomes_ready(self):
        from unittest.mock import Mock
        from jarvis_core.recovery_coordinator import CoreRecoveryCoordinator, RecoveryBatchReport
        repository = Mock()
        bridge = Mock()
        bridge._repository = repository
        coordinator = CoreRecoveryCoordinator(repository, bridge)
        coordinator.recover_pending_verifications = Mock(return_value=RecoveryBatchReport(
            scanned_count=1, verified_invocation_ids=("inv-1",),
            already_verified_invocation_ids=(), quarantined_invocations=(),
            deferred_invocations=(),
        ))
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.configure_startup_recovery(coordinator)
        result = runtime.start(correlation_id="runtime_recovery_001")
        self.assertEqual(result.snapshot.state, CoreState.READY)
        self.assertEqual(coordinator.recover_pending_verifications.call_count, 1)
        self.assertEqual(runtime.startup_recovery_report.verified_invocation_ids, ("inv-1",))

    def test_startup_recovery_gate_blocks_ready_on_quarantined_evidence(self):
        from unittest.mock import Mock
        from jarvis_core.recovery_coordinator import CoreRecoveryCoordinator, RecoveryBatchReport, QuarantinedInvocation
        repository = Mock()
        bridge = Mock()
        bridge._repository = repository
        coordinator = CoreRecoveryCoordinator(repository, bridge)
        coordinator.recover_pending_verifications = Mock(return_value=RecoveryBatchReport(
            scanned_count=1, verified_invocation_ids=(), already_verified_invocation_ids=(),
            quarantined_invocations=(QuarantinedInvocation("inv-unknown", "unknown", "unknown", "UNKNOWN_EVIDENCE"),),
            deferred_invocations=(),
        ))
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.configure_startup_recovery(coordinator)
        result = runtime.start(correlation_id="runtime_recovery_002")
        self.assertEqual(result.snapshot.state, CoreState.DEGRADED)
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            _ = runtime.task_scheduler

    def test_startup_recovery_gate_fails_closed_on_scan_exception(self):
        from unittest.mock import Mock
        from jarvis_core.recovery_coordinator import CoreRecoveryCoordinator
        repository = Mock()
        bridge = Mock()
        bridge._repository = repository
        coordinator = CoreRecoveryCoordinator(repository, bridge)
        coordinator.recover_pending_verifications = Mock(side_effect=RuntimeError("private detail"))
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.configure_startup_recovery(coordinator)
        result = runtime.start(correlation_id="runtime_recovery_003")
        self.assertEqual(result.snapshot.state, CoreState.DEGRADED)
        self.assertEqual(runtime.startup_recovery_error, "STARTUP_RECOVERY_FAILED")

    def test_startup_recovery_must_be_configured_before_start_and_only_once(self):
        from unittest.mock import Mock
        from jarvis_core.recovery_coordinator import CoreRecoveryCoordinator
        repository = Mock()
        bridge = Mock()
        bridge._repository = repository
        coordinator = CoreRecoveryCoordinator(repository, bridge)
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.start(correlation_id="runtime_recovery_004")
        with self.assertRaisesRegex(RuntimeCompositionError, "MUST_BE_CONFIGURED_BEFORE_START"):
            runtime.configure_startup_recovery(coordinator)

    def test_rejects_implicit_or_empty_paths(self):
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_DATABASE_PATH_REQUIRED"):
            CoreRuntimeComposition.from_explicit_paths(database_path="", policy_path="policy.json")
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_POLICY_PATH_REQUIRED"):
            CoreRuntimeComposition.from_explicit_paths(database_path="jarvis.db", policy_path="")


    def _provider_config_runtime(self):
        from jarvis_core.provider_config_store import SQLiteProviderConfigStore
        connection = sqlite3.connect(":memory:", isolation_level=None)
        connection.executescript("""
            CREATE TABLE provider_config_state (
                singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),
                revision INTEGER NOT NULL CHECK(revision>=0)
            );
            INSERT INTO provider_config_state VALUES(1,0);
            CREATE TABLE model_provider_configs (
                provider_id TEXT PRIMARY KEY,
                config_json TEXT NOT NULL CHECK(json_valid(config_json)),
                config_revision INTEGER NOT NULL CHECK(config_revision>=1)
            );
        """)
        runtime = CoreRuntimeComposition({"database": lambda: True})
        runtime.configure_provider_config_store(SQLiteProviderConfigStore(connection))
        return runtime, connection

    def test_provider_config_hydrates_before_ready_and_never_restores_credentials(self):
        from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass
        runtime, connection = self._provider_config_runtime()
        provider = ModelProvider(
            "persisted_local", ProviderEndpointClass.LOCAL, ("model_a",),
            frozenset({"structured_output"}), frozenset({"text"}),
            credential_ref="vault_handle_only",
        )
        saved = runtime.replace_persisted_provider_configuration(
            (provider,), expected_revision=0
        )
        self.assertEqual(saved.revision, 1)
        self.assertEqual(runtime.provider_registry_snapshot.providers, (saved.providers[0],))
        self.assertIsNone(runtime.provider_registry_snapshot.providers[0].credential_ref)
        result = runtime.start(correlation_id="provider_config_hydrate")
        self.assertEqual(result.snapshot.state, CoreState.READY)
        self.assertEqual(runtime.provider_config_snapshot.revision, 1)
        self.assertEqual(runtime.provider_config_error, None)
        self.assertEqual(runtime.provider_config_audit_snapshot[0][1], "SNAPSHOT_REPLACED")
        self.assertNotIn("vault_handle_only", repr(runtime.provider_config_audit_snapshot))
        runtime.stop()
        connection.close()

    def test_provider_config_storage_corruption_blocks_ready(self):
        runtime, connection = self._provider_config_runtime()
        connection.execute("DROP TABLE model_provider_configs")
        result = runtime.start(correlation_id="provider_config_corrupt")
        self.assertEqual(result.snapshot.state, CoreState.DEGRADED)
        self.assertEqual(runtime.provider_config_error, "PROVIDER_CONFIG_LOAD_FAILED")
        connection.close()

    def test_provider_config_updates_are_stopped_only_and_revision_checked(self):
        from jarvis_core.provider_config_store import ProviderConfigStoreError
        from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass
        runtime, connection = self._provider_config_runtime()
        provider = ModelProvider(
            "persisted_local", ProviderEndpointClass.LOCAL, ("model_a",),
            frozenset({"structured_output"}), frozenset({"text"}),
        )
        runtime.start(correlation_id="provider_config_update_ready")
        with self.assertRaisesRegex(RuntimeCompositionError, "REQUIRES_STOPPED"):
            runtime.replace_persisted_provider_configuration((provider,), expected_revision=0)
        runtime.stop()
        saved = runtime.replace_persisted_provider_configuration((provider,), expected_revision=0)
        self.assertEqual(saved.revision, 1)
        with self.assertRaisesRegex(RuntimeCompositionError, "UPDATE_FAILED"):
            runtime.replace_persisted_provider_configuration((), expected_revision=0)
        self.assertEqual(runtime.provider_config_snapshot.revision, 1)
        self.assertEqual(runtime.provider_config_audit_snapshot[-1][2], 1)
        connection.close()

    def test_provider_config_store_requires_persisted_update_api(self):
        from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass
        runtime, connection = self._provider_config_runtime()
        provider = ModelProvider(
            "persisted_local", ProviderEndpointClass.LOCAL, ("model_a",),
            frozenset({"structured_output"}), frozenset({"text"}),
        )
        with self.assertRaisesRegex(RuntimeCompositionError, "REQUIRES_PERSISTED_UPDATE"):
            runtime.register_model_provider(provider)
        connection.close()



    def test_runtime_conversation_turns_commit_validated_history_and_isolate_sessions(self):
        from jarvis_core.provider_inference import FakeProviderAdapter, InferenceResponse
        from jarvis_core.provider_routing import (
            DataClassification, ModelProvider, ModelRouteRequest, ProviderEndpointClass,
        )
        from jarvis_core.structured_response_validator import (
            ResponseField, StructuredResponseSchema,
        )

        runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=_stable_core_clock()
        )
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            runtime.create_conversation_session("chat-a")
        provider = ModelProvider(
            "fake-local", ProviderEndpointClass.TEST, ("fake-model",),
            frozenset({"structured_output"}), frozenset({"text"}),
        )
        runtime.register_model_provider(provider)
        runtime.start(correlation_id="runtime_conversation_001")
        created = runtime.create_conversation_session("chat-a")
        self.assertEqual(created.message_count, 0)
        with self.assertRaisesRegex(RuntimeCompositionError, "SESSION_EXISTS"):
            runtime.create_conversation_session("chat-a")
        runtime.create_conversation_session("chat-b")

        route = ModelRouteRequest(
            "fake-model", "text", frozenset({"structured_output"}),
            DataClassification.PUBLIC,
        )
        schema = StructuredResponseSchema(
            "jarvis.reply.v1", (ResponseField("answer", "string"),)
        )
        adapter1 = FakeProviderAdapter(InferenceResponse(
            "conversation-turn-001", "fake-local", "fake-model",
            '{"answer":"Hello. I am JARVIS."}', "stop",
            "2026-12-20T11:59:01Z", "2026-12-20T11:59:02Z",
        ))
        result1 = runtime.run_conversation_turn(
            session_id="chat-a", user_message="Hello",
            adapters={"fake-local": adapter1}, route_request=route,
            request_id="conversation-turn-001",
            deadline="2026-12-20T12:00:00Z", max_output_bytes=1024,
            schema=schema,
        )
        self.assertEqual(result1.validated_response.data["answer"], "Hello. I am JARVIS.")
        self.assertEqual(
            [(m.source, m.content) for m in adapter1.last_request.messages],
            [("user", "Hello")],
        )
        self.assertEqual(runtime.conversation_session("chat-a").message_count, 2)
        self.assertEqual(runtime.conversation_session("chat-b").message_count, 0)

        adapter2 = FakeProviderAdapter(InferenceResponse(
            "conversation-turn-002", "fake-local", "fake-model",
            '{"answer":"I remember your greeting."}', "stop",
            "2026-12-20T11:59:03Z", "2026-12-20T11:59:04Z",
        ))
        runtime.run_conversation_turn(
            session_id="chat-a", user_message="What did I say?",
            adapters={"fake-local": adapter2}, route_request=route,
            request_id="conversation-turn-002",
            deadline="2026-12-20T12:00:00Z", max_output_bytes=1024,
            schema=schema,
        )
        self.assertEqual(
            [(m.source, m.content) for m in adapter2.last_request.messages],
            [
                ("user", "Hello"),
                ("assistant_history", "Hello. I am JARVIS."),
                ("user", "What did I say?"),
            ],
        )
        self.assertEqual(runtime.conversation_session("chat-a").revision, 2)
        self.assertEqual(runtime.conversation_session("chat-a").message_count, 4)

        with self.assertRaisesRegex(RuntimeCompositionError, "PROVIDER_ADAPTER_UNAVAILABLE"):
            runtime.run_conversation_turn(
                session_id="chat-a", user_message="This must not be retained",
                adapters={}, route_request=route,
                request_id="conversation-turn-003",
                deadline="2026-12-20T12:00:00Z", max_output_bytes=1024,
                schema=schema,
            )
        snapshot = runtime.conversation_session("chat-a")
        self.assertEqual(snapshot.revision, 2)
        self.assertEqual(snapshot.message_count, 4)
        self.assertFalse(snapshot.pending_turn)
        runtime.stop()


if __name__ == "__main__":
    unittest.main()
