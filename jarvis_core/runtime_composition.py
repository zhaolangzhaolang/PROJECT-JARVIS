"""Explicit dependency composition for the JARVIS Core prototype.

This is the in-process composition root for readiness and trusted-session
orchestration. It performs no implicit path discovery and starts no operating
system services, processes, IPC listeners, skills, models, or desktop UI.
Native trust and process creation remain responsibilities of a future
platform-specific composition boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import threading
from datetime import datetime, timezone
from typing import Mapping

from jarvis_core.configuration import CoreConfiguration
from jarvis_core.lifecycle import CoreState, LifecycleSnapshot
from jarvis_core.module_registry import ModuleStartupPlan, default_core_module_registry
from jarvis_core.module_lifecycle import (
    ModuleLifecycleAdapter, ModuleLifecycleManager, ModuleRuntimeState,
)
from jarvis_core.module_health import ModuleHealthMonitor
from jarvis_core.resource_governor import ResourceGovernor
from jarvis_core.task_scheduler import TaskScheduler
from jarvis_core.sqlite_store import SQLiteTaskRepository
from jarvis_core.task_coordinator import TaskCoordinator
from jarvis_core.dispatcher import CoreDispatcher
from jarvis_core.recovery_coordinator import CoreRecoveryCoordinator, RecoveryBatchReport
from jarvis_core.readiness import (
    ReadinessCheck, database_readiness_check, load_policy_configuration,
    policy_readiness_check,
)
from jarvis_core.supervisor import CoreSupervisor, SupervisorResult
from jarvis_core.supervisor_session import CoreSessionSupervisor
from jarvis_core.trusted_launch import LaunchState, TrustedLaunchCoordinator
from jarvis_core.trusted_process_session import TrustedProcessSession
from jarvis_core.conversation_session import (
    ConversationSession, ConversationSessionError, ConversationSnapshot,
)
from jarvis_core.provider_registry import ProviderRegistry
from jarvis_core.provider_config_store import (
    PersistedProviderSnapshot, SQLiteProviderConfigStore,
)
from jarvis_core.provider_routing import ModelProvider, ModelRouteRequest
from jarvis_core.inference_request_builder import (
    InferenceEnvelopeAuthority, UntrustedInferenceMessage,
)
from jarvis_core.provider_inference import ProviderAdapter
from jarvis_core.structured_response_validator import StructuredResponseSchema
from jarvis_core.inference_orchestrator import (
    CoreInferenceResult, InferenceOrchestrationError, orchestrate_inference,
)
from jarvis_core.inference_audit import InferenceAuditLedger
from jarvis_core.core_clock import CoreClock, CoreClockError
from jarvis_core.owner_auth import OwnerAuthenticationService
from jarvis_core.credential_invocation import CoreCredentialInvoker, CredentialInvocationError
from jarvis_core.credential_boundary import CredentialAccessPermit
from jarvis_core.approval_review import ApprovalReviewEnvelope
from jarvis_core.action_source import (
    resolve_echo_action_source,
    build_echo_safe_preview_from_source,
    build_echo_approval_review_from_step,
    verify_echo_approval_review_from_step_is_current,
)
from jarvis_core.safe_preview import SafePreviewProjection


class RuntimeCompositionError(RuntimeError):
    """Stable, non-sensitive composition-root contract failure."""


@dataclass(frozen=True)
class RuntimeCompositionSnapshot:
    core: LifecycleSnapshot
    launch_state: LaunchState
    process_session_created: bool


class CoreRuntimeComposition:
    """Own the fixed Core dependency graph for one in-process runtime instance.

    The readiness supervisor is constructed from explicit, trusted checks.
    The launch coordinator is kept separate: a healthy Core does not imply a
    trusted executable or a running desktop process.
    """

    def __init__(
        self,
        checks: Mapping[str, ReadinessCheck],
        *,
        launch_coordinator: TrustedLaunchCoordinator | None = None,
        configuration: CoreConfiguration | None = None,
        _core_clock: CoreClock | None = None,
    ) -> None:
        self._lock = threading.RLock()
        if _core_clock is not None and not isinstance(_core_clock, CoreClock):
            raise RuntimeCompositionError("RUNTIME_CORE_CLOCK_INVALID")
        if configuration is not None and not isinstance(configuration, CoreConfiguration):
            raise RuntimeCompositionError("RUNTIME_CONFIGURATION_TYPE_INVALID")
        self._core_clock = _core_clock if _core_clock is not None else CoreClock()
        self._readiness_checks = dict(checks)
        self._readiness_checks["core_clock"] = self._core_clock_readiness_check
        self._readiness = CoreSupervisor(self._readiness_checks)
        self._startup_recovery: CoreRecoveryCoordinator | None = None
        self._startup_recovery_limit = 256
        self._startup_recovery_report: RecoveryBatchReport | None = None
        self._startup_recovery_error: str | None = None
        self._module_registry = default_core_module_registry()
        self._configuration = configuration
        self._launch = launch_coordinator or TrustedLaunchCoordinator()
        self._session_supervisor: CoreSessionSupervisor | None = None
        self._module_lifecycle: ModuleLifecycleManager | None = None
        self._resource_governor: ResourceGovernor | None = None
        self._task_scheduler: TaskScheduler | None = None
        self._task_coordinator: TaskCoordinator | None = None
        self._task_repository: SQLiteTaskRepository | None = None
        self._dispatcher: CoreDispatcher | None = None
        self._provider_registry = ProviderRegistry()
        self._conversation_sessions: dict[str, ConversationSession] = {}
        self._inference_audit = InferenceAuditLedger()
        self._inference_envelope_authority = InferenceEnvelopeAuthority()
        self._provider_config_store: SQLiteProviderConfigStore | None = None
        self._provider_config_snapshot: PersistedProviderSnapshot | None = None
        self._provider_config_error: str | None = None
        self._provider_config_audit: list[tuple[int, str, int, tuple[str, ...]]] = []
        self._owner_authentication_service: OwnerAuthenticationService | None = None
        self._credential_invoker: CoreCredentialInvoker | None = None

    @classmethod
    def from_configuration(cls, configuration: CoreConfiguration) -> "CoreRuntimeComposition":
        """Compose readiness from a validated immutable Core configuration."""
        if not isinstance(configuration, CoreConfiguration):
            raise RuntimeCompositionError("RUNTIME_CONFIGURATION_TYPE_INVALID")
        try:
            policy = load_policy_configuration(configuration.policy_path)
            checks = {
                "database": database_readiness_check(configuration.database_path),
                "policy": policy_readiness_check(policy),
            }
            runtime = cls(checks, configuration=configuration)
            runtime.module_startup_plan()
            return runtime
        except Exception as exc:
            raise RuntimeCompositionError("RUNTIME_CONFIGURATION_INVALID") from exc

    @property
    def configuration(self) -> CoreConfiguration | None:
        """Return the immutable configuration snapshot, if explicitly supplied."""
        return self._configuration

    @property
    def core_clock(self) -> CoreClock:
        """Expose the single Runtime-owned clock for trusted Core components."""
        return self._core_clock

    def _core_clock_readiness_check(self) -> bool:
        try:
            self._core_clock.read()
            self._core_clock.require_healthy()
            return True
        except CoreClockError:
            return False

    def _read_core_utc(self) -> str:
        """Read one healthy Core-owned UTC instant for a trusted operation."""
        reading = self._core_clock.read()
        self._core_clock.require_healthy()
        return reading.utc_now

    @classmethod
    def from_explicit_paths(
        cls, *, database_path: str | Path, policy_path: str | Path
    ) -> "CoreRuntimeComposition":
        """Build readiness adapters bound to two caller-supplied paths."""
        if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
            raise RuntimeCompositionError("RUNTIME_DATABASE_PATH_REQUIRED")
        if not isinstance(policy_path, (str, Path)) or not str(policy_path).strip():
            raise RuntimeCompositionError("RUNTIME_POLICY_PATH_REQUIRED")
        try:
            policy = load_policy_configuration(policy_path)
            checks = {
                "database": database_readiness_check(database_path),
                "policy": policy_readiness_check(policy),
            }
        except Exception as exc:
            raise RuntimeCompositionError("RUNTIME_CONFIGURATION_INVALID") from exc
        return cls(checks)

    @property
    def snapshot(self) -> RuntimeCompositionSnapshot:
        with self._lock:
            return RuntimeCompositionSnapshot(
                core=self._readiness.snapshot,
                launch_state=self._launch.snapshot.state,
                process_session_created=self._session_supervisor is not None,
            )

    def module_startup_plan(self, requested_modules: tuple[str, ...] | None = None) -> ModuleStartupPlan:
        """Return a validated built-in plan; never imports or activates modules."""
        with self._lock:
            try:
                selected = requested_modules
                if selected is None and self._configuration is not None:
                    selected = self._configuration.optional_modules
                return self._module_registry.plan(selected)
            except ValueError as exc:
                raise RuntimeCompositionError("RUNTIME_MODULE_PLAN_INVALID") from exc

    def create_module_lifecycle_manager(
        self,
        adapters: Mapping[str, ModuleLifecycleAdapter],
        requested_modules: tuple[str, ...] | None = None,
    ) -> ModuleLifecycleManager:
        """Bind trusted built-in adapters after Core readiness; never discovers code."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if self._module_lifecycle is not None:
                raise RuntimeCompositionError("RUNTIME_MODULE_MANAGER_ALREADY_CREATED")
            plan = self.module_startup_plan(requested_modules)
            try:
                manager = ModuleLifecycleManager(plan, adapters)
            except Exception as exc:
                raise RuntimeCompositionError("RUNTIME_MODULE_ADAPTERS_INVALID") from exc
            self._module_lifecycle = manager
            return manager

    def module_health_monitor(self) -> ModuleHealthMonitor:
        """Return a polling-only monitor for the one bound module manager."""
        with self._lock:
            if self._module_lifecycle is None:
                raise RuntimeCompositionError("RUNTIME_MODULE_MANAGER_NOT_CREATED")
            return ModuleHealthMonitor(self._module_lifecycle)

    @property
    def resource_governor(self) -> ResourceGovernor:
        """Lazily create the inert in-memory resource admission controller."""
        with self._lock:
            if self._resource_governor is None:
                workers = (
                    self._configuration.max_background_workers
                    if self._configuration is not None else 1
                )
                memory = (
                    self._configuration.max_memory_mb
                    if self._configuration is not None else 2048
                )
                self._resource_governor = ResourceGovernor(
                    max_workers=workers, max_memory_mb=memory
                )
            return self._resource_governor

    @property
    def task_scheduler(self) -> TaskScheduler:
        """Return the single explicit in-process scheduler after Core readiness."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if self._task_scheduler is None:
                self._task_scheduler = TaskScheduler(self.resource_governor)
            return self._task_scheduler

    def create_task_coordinator(
        self, repository: SQLiteTaskRepository
    ) -> TaskCoordinator:
        """Bind one durable task coordinator to the Core-owned scheduler."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if self._task_coordinator is not None:
                raise RuntimeCompositionError("RUNTIME_TASK_COORDINATOR_ALREADY_CREATED")
            if not isinstance(repository, SQLiteTaskRepository):
                raise RuntimeCompositionError("RUNTIME_TASK_REPOSITORY_INVALID")
            try:
                coordinator = TaskCoordinator(
                    repository, self.task_scheduler, clock=self._read_core_utc
                )
            except Exception as exc:
                raise RuntimeCompositionError("RUNTIME_TASK_COORDINATOR_INVALID") from exc
            self._task_coordinator = coordinator
            self._task_repository = repository
            return coordinator

    def create_owner_authentication_service(
        self, repository: SQLiteTaskRepository,
    ) -> None:
        """Bind the one owner-authentication service to a trusted repository."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if not isinstance(repository, SQLiteTaskRepository):
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_REPOSITORY_INVALID")
            if self._owner_authentication_service is not None:
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_ALREADY_CREATED")
            try:
                self._owner_authentication_service = OwnerAuthenticationService(repository)
            except Exception:
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_UNAVAILABLE") from None

    def issue_owner_auth_challenge(
        self, *, owner_id: str, audit: Mapping[str, object], ttl_seconds: int = 90,
    ) -> dict[str, str]:
        """Issue a one-time owner challenge with Core-owned time and audit time."""
        with self._lock:
            service = self._owner_authentication_service
            if self._readiness.snapshot.state is not CoreState.READY or service is None:
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_NOT_READY")
            if not isinstance(audit, Mapping):
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_AUDIT_INVALID")
            try:
                core_now = self._read_core_utc()
                core_audit = dict(audit)
                core_audit["timestamp"] = core_now
                return service.issue_challenge(
                    owner_id=owner_id, now=core_now, audit=core_audit,
                    ttl_seconds=ttl_seconds,
                )
            except Exception as exc:
                code = getattr(exc, "code", None)
                if isinstance(code, str) and code:
                    raise RuntimeCompositionError(f"RUNTIME_OWNER_AUTH_FAILED:{code}") from None
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_FAILED") from None

    def authenticate_owner(
        self, *, challenge_id: str, signature_b64: str,
        audit: Mapping[str, object],
    ):
        """Redeem one owner challenge using a single CoreClock instant."""
        with self._lock:
            service = self._owner_authentication_service
            if self._readiness.snapshot.state is not CoreState.READY or service is None:
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_NOT_READY")
            if not isinstance(audit, Mapping):
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_AUDIT_INVALID")
            try:
                core_now = self._read_core_utc()
                core_audit = dict(audit)
                core_audit["timestamp"] = core_now
                return service.authenticate(
                    challenge_id=challenge_id, signature_b64=signature_b64,
                    now=core_now, audit=core_audit,
                )
            except Exception as exc:
                code = getattr(exc, "code", None)
                if isinstance(code, str) and code:
                    raise RuntimeCompositionError(f"RUNTIME_OWNER_AUTH_FAILED:{code}") from None
                raise RuntimeCompositionError("RUNTIME_OWNER_AUTH_FAILED") from None

    def ingest_verified_skill_artifact(
        self, repository: SQLiteTaskRepository, *, package: bytes,
        signed_statement: Mapping[str, object], signature_b64: str,
        provenance_id: str, verifier_id: str, verifier_version: str,
        actor_id: str, audit: Mapping[str, object],
        source_ref: str | None = None,
    ) -> dict[str, object]:
        """Ingest one signed artifact using a single Runtime-owned time reading.

        Callers cannot supply an authoritative timestamp. The same CoreClock
        instant is bound to archive inspection, in-transaction trust-root
        revalidation, registry/provenance timestamps, and the audit event.
        """
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if not isinstance(repository, SQLiteTaskRepository):
                raise RuntimeCompositionError("RUNTIME_ARTIFACT_REPOSITORY_INVALID")
            if not isinstance(audit, Mapping):
                raise RuntimeCompositionError("RUNTIME_ARTIFACT_AUDIT_INVALID")
            try:
                core_now = self._read_core_utc()
            except CoreClockError:
                raise RuntimeCompositionError("RUNTIME_CLOCK_UNAVAILABLE") from None
            core_audit = dict(audit)
            core_audit["timestamp"] = core_now
            try:
                return repository.ingest_verified_skill_artifact(
                    package=package,
                    signed_statement=signed_statement,
                    signature_b64=signature_b64,
                    provenance_id=provenance_id,
                    verifier_id=verifier_id,
                    verifier_version=verifier_version,
                    actor_id=actor_id,
                    now=core_now,
                    audit=core_audit,
                    source_ref=source_ref,
                )
            except Exception as exc:
                # Keep the repository's stable domain error code without
                # leaking SQLite details, signed payloads, or local paths.
                code = getattr(exc, "code", None)
                if isinstance(code, str) and code:
                    raise RuntimeCompositionError(f"RUNTIME_ARTIFACT_INGEST_FAILED:{code}") from None
                raise RuntimeCompositionError("RUNTIME_ARTIFACT_INGEST_FAILED") from None

    def configure_credential_invoker(self, invoker: CoreCredentialInvoker) -> None:
        """Bind the single trusted credential invoker before Core startup."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.STOPPED:
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_CONFIG_REQUIRES_STOPPED")
            if self._credential_invoker is not None:
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_INVOKER_ALREADY_CONFIGURED")
            if not isinstance(invoker, CoreCredentialInvoker):
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_INVOKER_INVALID")
            self._credential_invoker = invoker

    def issue_credential_permit(
        self, provider_id: str, *, request_id: str, ttl_seconds: int = 60,
    ) -> CredentialAccessPermit:
        """Issue a short-lived permit from the live Core registry and binding."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if self._credential_invoker is None:
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_INVOKER_NOT_CONFIGURED")
            if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 120:
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_PERMIT_TTL_INVALID")
            try:
                core_now = self._read_core_utc()
                with self._provider_registry.guard() as snapshot:
                    provider = next(
                        (item for item in snapshot.providers if item.provider_id == provider_id),
                        None,
                    )
                    if provider is None:
                        raise RuntimeCompositionError("RUNTIME_PROVIDER_NOT_FOUND")
                    return self._credential_invoker.issue_permit(
                        provider, request_id=request_id, now=core_now,
                        ttl_seconds=ttl_seconds,
                    )
            except RuntimeCompositionError:
                raise
            except CoreClockError:
                raise RuntimeCompositionError("RUNTIME_CLOCK_UNAVAILABLE") from None
            except CredentialInvocationError as exc:
                raise RuntimeCompositionError(
                    f"RUNTIME_CREDENTIAL_PERMIT_ISSUE_FAILED:{exc.code}"
                ) from None
            except Exception:
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_PERMIT_ISSUE_FAILED") from None

    def invoke_credential_operation(
        self, provider: ModelProvider, permit: CredentialAccessPermit, *,
        request_id: str, operation,
    ):
        """Invoke a trusted synchronous Core callback using one CoreClock instant.

        This callback is an internal Core trust boundary, never a model,
        plugin, CLI, or provider-adapter callback. Callers cannot supply time.
        """
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if self._credential_invoker is None:
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_INVOKER_NOT_CONFIGURED")
            try:
                core_now = self._read_core_utc()
            except CoreClockError:
                raise RuntimeCompositionError("RUNTIME_CLOCK_UNAVAILABLE") from None
            try:
                return self._credential_invoker.invoke(
                    provider, permit, request_id=request_id,
                    now=core_now, operation=operation,
                )
            except CredentialInvocationError as exc:
                raise RuntimeCompositionError(
                    f"RUNTIME_CREDENTIAL_INVOCATION_FAILED:{exc.code}"
                ) from None
            except Exception:
                raise RuntimeCompositionError("RUNTIME_CREDENTIAL_INVOCATION_FAILED") from None

    @property
    def credential_audit_snapshot(self):
        """Return immutable metadata-only credential audit events."""
        with self._lock:
            if self._credential_invoker is None:
                return ()
            return self._credential_invoker.audit_snapshot

    def build_echo_safe_preview_for_step(
        self, *, task_id: str, step_id: str,
    ) -> SafePreviewProjection:
        """Build an ephemeral, review-only preview from Core-resolved task input."""
        with self._lock:
            repository = self._task_repository
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if repository is None:
                raise RuntimeCompositionError("RUNTIME_ACTION_SOURCE_REPOSITORY_NOT_BOUND")
            try:
                core_now = self._read_core_utc()
                source = resolve_echo_action_source(
                    repository, task_id=task_id, step_id=step_id,
                )
                return build_echo_safe_preview_from_source(
                    source, created_at=core_now,
                )
            except CoreClockError:
                raise RuntimeCompositionError("RUNTIME_CLOCK_UNAVAILABLE") from None
            except Exception as exc:
                code = getattr(exc, "code", None)
                if isinstance(code, str) and code:
                    raise RuntimeCompositionError(
                        f"RUNTIME_ACTION_PREVIEW_FAILED:{code}"
                    ) from None
                raise RuntimeCompositionError("RUNTIME_ACTION_PREVIEW_FAILED") from None

    def build_echo_approval_review(
        self, *, approval_id: str, canonical_input: object,
    ) -> ApprovalReviewEnvelope:
        """Deprecated caller-canonical-input path; fail closed."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            raise RuntimeCompositionError("RUNTIME_APPROVAL_SOURCE_REQUIRED")

    def verify_echo_approval_review_current(
        self, *, envelope: ApprovalReviewEnvelope,
        canonical_input: object,
    ) -> None:
        """Deprecated caller-canonical-input path; fail closed."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            raise RuntimeCompositionError("RUNTIME_APPROVAL_SOURCE_REQUIRED")

    def build_echo_approval_review_for_step(
        self, *, approval_id: str, task_id: str, step_id: str,
    ) -> ApprovalReviewEnvelope:
        """Build a source-bound review from one shared Core-owned read snapshot."""
        with self._lock:
            repository = self._task_repository
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if repository is None:
                raise RuntimeCompositionError("RUNTIME_APPROVAL_REPOSITORY_NOT_BOUND")
            try:
                core_now = self._read_core_utc()
                return build_echo_approval_review_from_step(
                    repository, approval_id=approval_id,
                    task_id=task_id, step_id=step_id, now=core_now,
                )
            except CoreClockError:
                raise RuntimeCompositionError("RUNTIME_CLOCK_UNAVAILABLE") from None
            except Exception as exc:
                code = getattr(exc, "code", None)
                if isinstance(code, str) and code:
                    raise RuntimeCompositionError(
                        f"RUNTIME_APPROVAL_REVIEW_FAILED:{code}"
                    ) from None
                raise RuntimeCompositionError("RUNTIME_APPROVAL_REVIEW_FAILED") from None

    def verify_echo_approval_review_for_step_current(
        self, *, envelope: ApprovalReviewEnvelope,
        task_id: str, step_id: str,
    ) -> None:
        """Recheck source, approval and snapshot in one Core-owned read snapshot."""
        with self._lock:
            repository = self._task_repository
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if repository is None:
                raise RuntimeCompositionError("RUNTIME_APPROVAL_REPOSITORY_NOT_BOUND")
            if not isinstance(envelope, ApprovalReviewEnvelope):
                raise RuntimeCompositionError("RUNTIME_APPROVAL_INPUT_INVALID")
            try:
                core_now = self._read_core_utc()
                verify_echo_approval_review_from_step_is_current(
                    repository, envelope=envelope,
                    task_id=task_id, step_id=step_id, now=core_now,
                )
            except CoreClockError:
                raise RuntimeCompositionError("RUNTIME_CLOCK_UNAVAILABLE") from None
            except Exception as exc:
                code = getattr(exc, "code", None)
                if isinstance(code, str) and code:
                    raise RuntimeCompositionError(
                        f"RUNTIME_APPROVAL_REVIEW_FAILED:{code}"
                    ) from None
                raise RuntimeCompositionError("RUNTIME_APPROVAL_REVIEW_FAILED") from None

    def create_dispatcher(self, repository: SQLiteTaskRepository) -> CoreDispatcher:
        """Create the single dispatcher only after its Core coordinator exists."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if self._task_coordinator is None or repository is not self._task_repository:
                raise RuntimeCompositionError("RUNTIME_TASK_COORDINATOR_REQUIRED")
            if self._dispatcher is not None:
                raise RuntimeCompositionError("RUNTIME_DISPATCHER_ALREADY_CREATED")
            try:
                dispatcher = CoreDispatcher(repository, self._task_coordinator)
            except Exception as exc:
                raise RuntimeCompositionError("RUNTIME_DISPATCHER_INVALID") from exc
            self._dispatcher = dispatcher
            return dispatcher

    @property
    def provider_registry_snapshot(self):
        """Return immutable provider metadata; never expose mutable registry internals."""
        return self._provider_registry.snapshot()

    @property
    def inference_audit_snapshot(self):
        """Return immutable metadata-only audit events; never expose the mutable ledger."""
        return self._inference_audit.snapshot

    @property
    def provider_config_snapshot(self) -> PersistedProviderSnapshot | None:
        with self._lock:
            return self._provider_config_snapshot

    @property
    def provider_config_error(self) -> str | None:
        with self._lock:
            return self._provider_config_error

    @property
    def provider_config_audit_snapshot(self) -> tuple[tuple[int, str, int, tuple[str, ...]], ...]:
        with self._lock:
            return tuple(self._provider_config_audit)

    def configure_provider_config_store(self, store: SQLiteProviderConfigStore) -> None:
        """Install durable provider metadata hydration before the first Core start."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.STOPPED:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_MUST_BE_CONFIGURED_BEFORE_START")
            if self._provider_config_store is not None:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_ALREADY_CONFIGURED")
            if not isinstance(store, SQLiteProviderConfigStore):
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_STORE_INVALID")
            self._provider_config_store = store

            def provider_config_check() -> bool:
                try:
                    snapshot = store.load()
                    self._provider_registry.replace_all(snapshot.providers)
                    self._provider_config_snapshot = snapshot
                    self._provider_config_error = None
                    return True
                except Exception:
                    self._provider_config_error = "PROVIDER_CONFIG_LOAD_FAILED"
                    return False

            self._readiness_checks["provider_config"] = provider_config_check
            self._readiness = CoreSupervisor(self._readiness_checks)

    def replace_persisted_provider_configuration(
        self, providers: tuple[ModelProvider, ...], *, expected_revision: int
    ) -> PersistedProviderSnapshot:
        """Persist and publish a complete provider snapshot while Core is STOPPED."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.STOPPED:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_REQUIRES_STOPPED")
            if self._provider_config_store is None:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_STORE_NOT_CONFIGURED")
            if not isinstance(providers, tuple) or any(not isinstance(p, ModelProvider) for p in providers):
                raise RuntimeCompositionError("RUNTIME_PROVIDER_METADATA_INVALID")
            if len({p.provider_id for p in providers}) != len(providers):
                raise RuntimeCompositionError("RUNTIME_PROVIDER_METADATA_INVALID")
            if len(self._provider_config_audit) >= 4096:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_AUDIT_FULL")
            try:
                snapshot = self._provider_config_store.replace_snapshot(
                    providers, expected_revision=expected_revision
                )
                self._provider_registry.replace_all(snapshot.providers)
                self._provider_config_snapshot = snapshot
                self._provider_config_error = None
                self._provider_config_audit.append((
                    len(self._provider_config_audit) + 1, "SNAPSHOT_REPLACED",
                    snapshot.revision, tuple(p.provider_id for p in snapshot.providers),
                ))
                return snapshot
            except Exception:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_UPDATE_FAILED") from None

    def register_model_provider(self, provider: ModelProvider) -> None:
        """Register provider metadata before startup; no adapter or credential is loaded."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.STOPPED:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_REGISTRATION_REQUIRES_STOPPED")
            if self._provider_config_store is not None:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_CONFIG_REQUIRES_PERSISTED_UPDATE")
            if not isinstance(provider, ModelProvider):
                raise RuntimeCompositionError("RUNTIME_PROVIDER_METADATA_INVALID")
            try:
                self._provider_registry.register(provider)
            except Exception as exc:
                raise RuntimeCompositionError("RUNTIME_PROVIDER_REGISTRATION_FAILED") from exc

    def create_conversation_session(self, session_id: str) -> ConversationSnapshot:
        """Create one bounded in-memory conversation after Core readiness."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
                raise RuntimeCompositionError("RUNTIME_CONVERSATION_SESSION_ID_INVALID")
            if session_id in self._conversation_sessions:
                raise RuntimeCompositionError("RUNTIME_CONVERSATION_SESSION_EXISTS")
            try:
                session = ConversationSession(
                    session_id, max_messages=64, max_input_bytes=32_768
                )
            except (TypeError, ValueError):
                raise RuntimeCompositionError("RUNTIME_CONVERSATION_SESSION_INVALID") from None
            self._conversation_sessions[session_id] = session
            return session.snapshot

    def conversation_session(self, session_id: str) -> ConversationSnapshot:
        """Return an immutable snapshot without exposing mutable session state."""
        if not isinstance(session_id, str):
            raise RuntimeCompositionError("RUNTIME_CONVERSATION_SESSION_ID_INVALID")
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            session = self._conversation_sessions.get(session_id)
            if session is None:
                raise RuntimeCompositionError("RUNTIME_CONVERSATION_SESSION_NOT_FOUND")
            return session.snapshot

    def run_conversation_turn(
        self,
        *,
        session_id: str,
        user_message: str,
        adapters: Mapping[str, ProviderAdapter],
        route_request: ModelRouteRequest,
        request_id: str,
        deadline: str,
        max_output_bytes: int,
        schema: StructuredResponseSchema,
    ) -> CoreInferenceResult:
        """Run one Core-owned conversation turn; commit only a validated answer.

        The response schema must contain a string field named answer.
        Failed inference or response extraction aborts the staged user turn.
        """
        if not isinstance(session_id, str):
            raise RuntimeCompositionError("RUNTIME_CONVERSATION_SESSION_ID_INVALID")
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            session = self._conversation_sessions.get(session_id)
        if session is None:
            raise RuntimeCompositionError("RUNTIME_CONVERSATION_SESSION_NOT_FOUND")
        try:
            turn = session.begin_turn(user_message)
        except ConversationSessionError as exc:
            raise RuntimeCompositionError(exc.args[0]) from None
        try:
            result = self.run_inference(
                adapters=adapters,
                route_request=route_request,
                request_id=request_id,
                deadline=deadline,
                max_output_bytes=max_output_bytes,
                schema=schema,
                messages=turn.messages,
                max_input_bytes=32_768,
                max_messages=64,
            )
            answer = result.validated_response.data.get("answer")
            if not isinstance(answer, str) or not answer.strip():
                raise RuntimeCompositionError("RUNTIME_CONVERSATION_ANSWER_INVALID")
            session.commit_turn(turn.turn_id, answer)
            return result
        except Exception:
            try:
                session.abort_turn(turn.turn_id)
            except ConversationSessionError:
                pass
            raise

    def run_inference(
        self,
        *,
        adapters: Mapping[str, ProviderAdapter],
        route_request: ModelRouteRequest,
        request_id: str,
        deadline: str,
        max_output_bytes: int,
        schema: StructuredResponseSchema,
        messages: tuple[UntrustedInferenceMessage, ...],
        max_input_bytes: int = 32_768,
        max_messages: int = 64,
    ) -> CoreInferenceResult:
        """Run one bounded inference and append a metadata-only audit event.

        Audit capacity is reserved before any adapter can be invoked. If the
        ledger is full, inference is refused; previous audit evidence is never
        silently evicted. Prompt and response content are never recorded.
        """
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            self._inference_audit.ensure_capacity()
            try:
                core_now = self._read_core_utc()
            except CoreClockError:
                raise RuntimeCompositionError("RUNTIME_CLOCK_UNAVAILABLE") from None

            def safe_id(value):
                import re
                return value if (
                    isinstance(value, str)
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value)
                ) else None

            event_fields = {
                "request_id": safe_id(request_id),
                "provider_id": None,
                "model_id": safe_id(getattr(route_request, "model_id", None)),
                "schema_id": safe_id(getattr(schema, "schema_id", None)),
                "registry_revision": self._provider_registry.snapshot().revision,
                "data_classification": "private",
                "event_timestamp": core_now,
                "input_bytes": None,
                "output_bytes": None,
                "outcome_code": "RUNTIME_INFERENCE_FAILED",
            }
            try:
                result = orchestrate_inference(
                    registry=self._provider_registry,
                    authority=self._inference_envelope_authority,
                    adapters=adapters,
                    route_request=route_request,
                    request_id=request_id,
                    deadline=deadline,
                    max_output_bytes=max_output_bytes,
                    schema=schema,
                    messages=messages,
                    now=core_now,
                    received_at=core_now,
                    max_input_bytes=max_input_bytes,
                    max_messages=max_messages,
                )
                event_fields.update({
                    "provider_id": safe_id(result.envelope.route.provider_id),
                    "model_id": safe_id(result.envelope.route.model_id),
                    "schema_id": safe_id(result.envelope.schema_id),
                    "data_classification": result.envelope.data_classification,
                    "input_bytes": result.envelope.input_bytes,
                    "output_bytes": result.validated_response.output_bytes,
                    "outcome_code": "SUCCESS",
                })
                self._inference_audit.append(**event_fields)
                return result
            except Exception as exc:
                if isinstance(exc, InferenceOrchestrationError):
                    event_fields["outcome_code"] = exc.code
                self._inference_audit.append(**event_fields)
                if isinstance(exc, RuntimeCompositionError):
                    raise
                raise RuntimeCompositionError("RUNTIME_INFERENCE_FAILED") from None

    @property
    def launch_coordinator(self) -> TrustedLaunchCoordinator:
        """Core-internal coordinator for trusted adapters; not a trust proof API."""
        return self._launch

    @property
    def startup_recovery_report(self) -> RecoveryBatchReport | None:
        with self._lock:
            return self._startup_recovery_report

    @property
    def startup_recovery_error(self) -> str | None:
        with self._lock:
            return self._startup_recovery_error

    def configure_startup_recovery(
        self, coordinator: CoreRecoveryCoordinator, *, limit: int = 256,
    ) -> None:
        """Install a mandatory recovery readiness check before the first start."""
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.STOPPED:
                raise RuntimeCompositionError("RUNTIME_RECOVERY_GATE_MUST_BE_CONFIGURED_BEFORE_START")
            if self._startup_recovery is not None:
                raise RuntimeCompositionError("RUNTIME_RECOVERY_GATE_ALREADY_CONFIGURED")
            if not isinstance(coordinator, CoreRecoveryCoordinator):
                raise RuntimeCompositionError("RUNTIME_RECOVERY_COORDINATOR_INVALID")
            if type(limit) is not int or not 1 <= limit <= 1024:
                raise RuntimeCompositionError("RUNTIME_RECOVERY_LIMIT_INVALID")
            self._startup_recovery = coordinator
            self._startup_recovery_limit = limit

            def recovery_check() -> bool:
                try:
                    report = coordinator.recover_pending_verifications(limit=limit)
                    self._startup_recovery_report = report
                    self._startup_recovery_error = None
                    unresolved = any(
                        item.reason != "NO_RECEIPTS"
                        for item in report.quarantined_invocations
                    )
                    return not unresolved and not report.deferred_invocations
                except Exception:
                    self._startup_recovery_report = None
                    self._startup_recovery_error = "STARTUP_RECOVERY_FAILED"
                    return False

            self._readiness_checks["startup_recovery"] = recovery_check
            self._readiness = CoreSupervisor(self._readiness_checks)

    def start(self, *, correlation_id: str) -> SupervisorResult:
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.STOPPED:
                raise RuntimeCompositionError("RUNTIME_START_STATE_INVALID")
            return self._readiness.start(correlation_id=correlation_id)

    def stop(self) -> LifecycleSnapshot:
        with self._lock:
            if self._session_supervisor is not None:
                session_state = self._session_supervisor.snapshot.session.state
                if session_state is not ProcessSessionState.CLOSED:
                    raise RuntimeCompositionError("RUNTIME_PROCESS_SESSION_NOT_CLOSED")
            if self._task_scheduler is not None:
                scheduler_snapshot = self._task_scheduler.snapshot
                if (scheduler_snapshot.pending or scheduler_snapshot.active
                        or scheduler_snapshot.paused):
                    raise RuntimeCompositionError("RUNTIME_TASK_SCHEDULER_NOT_DRAINED")
            if self._module_lifecycle is not None:
                module_snapshot = self._module_lifecycle.snapshot
                if module_snapshot.state is not ModuleRuntimeState.STOPPED:
                    module_snapshot = self._module_lifecycle.stop()
                if module_snapshot.state is not ModuleRuntimeState.STOPPED:
                    raise RuntimeCompositionError("RUNTIME_MODULE_SHUTDOWN_INCOMPLETE")
            try:
                return self._readiness.stop()
            except Exception as exc:
                raise RuntimeCompositionError("RUNTIME_STOP_STATE_INVALID") from exc

    def create_process_session_supervisor(self) -> CoreSessionSupervisor:
        """Create one session orchestrator only after Core and executable trust are ready.

        The caller must already have completed native installation and
        executable verification and advanced the coordinator accordingly.
        This method itself verifies no files and creates no process or pipe.
        """
        with self._lock:
            if self._readiness.snapshot.state is not CoreState.READY:
                raise RuntimeCompositionError("RUNTIME_CORE_NOT_READY")
            if self._launch.snapshot.state is not LaunchState.EXECUTABLE_TRUSTED:
                raise RuntimeCompositionError("RUNTIME_EXECUTABLE_NOT_TRUSTED")
            if self._session_supervisor is not None:
                raise RuntimeCompositionError("RUNTIME_SESSION_ALREADY_CREATED")
            self._session_supervisor = CoreSessionSupervisor(
                self._launch, TrustedProcessSession()
            )
            return self._session_supervisor


# Imported late to keep the public state model explicit and avoid circular imports.
from jarvis_core.trusted_process_session import ProcessSessionState
