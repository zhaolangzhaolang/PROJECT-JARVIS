"""Explicit lifecycle manager for trusted, built-in Core module adapters.

This manager executes only adapters supplied by the trusted Core composition
root for a validated startup plan. It has no dynamic registration, imports,
plugin discovery, or implicit service creation.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
import threading
from typing import Callable, Mapping

from jarvis_core.module_registry import CoreModuleSpec, ModuleStartupPlan


class ModuleLifecycleError(RuntimeError):
    """Stable module lifecycle contract error."""


class ModuleRuntimeState(str, Enum):
    PENDING = "pending"
    STARTING = "starting"
    RUNNING = "running"
    DEGRADED = "degraded"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class ModuleLifecycleAdapter:
    start: Callable[[], bool]
    stop: Callable[[], bool]
    health_check: Callable[[], bool]


@dataclass(frozen=True)
class ModuleRuntimeSnapshot:
    name: str
    state: ModuleRuntimeState
    required: bool
    failure_code: str | None


@dataclass(frozen=True)
class ModuleLifecycleSnapshot:
    state: ModuleRuntimeState
    modules: tuple[ModuleRuntimeSnapshot, ...]
    started_order: tuple[str, ...]


_FAILURE_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


class ModuleLifecycleManager:
    """Run a fixed plan using explicitly injected trusted adapter callables."""

    def __init__(
        self,
        plan: ModuleStartupPlan,
        adapters: Mapping[str, ModuleLifecycleAdapter],
    ) -> None:
        if not isinstance(plan, ModuleStartupPlan):
            raise ModuleLifecycleError("MODULE_PLAN_TYPE_INVALID")
        if not isinstance(adapters, Mapping):
            raise ModuleLifecycleError("MODULE_ADAPTERS_INVALID")
        specs = plan.ordered_modules
        if not isinstance(specs, tuple) or not specs:
            raise ModuleLifecycleError("MODULE_PLAN_INVALID")
        if any(not isinstance(spec, CoreModuleSpec) for spec in specs):
            raise ModuleLifecycleError("MODULE_PLAN_INVALID")
        if any(not isinstance(spec.name, str) for spec in specs):
            raise ModuleLifecycleError("MODULE_PLAN_INVALID")
        names = tuple(spec.name for spec in specs)
        if len(set(names)) != len(names):
            raise ModuleLifecycleError("MODULE_PLAN_INVALID")
        seen: set[str] = set()
        for spec in specs:
            if not isinstance(spec.dependencies, tuple) or not set(spec.dependencies).issubset(names):
                raise ModuleLifecycleError("MODULE_PLAN_DEPENDENCY_INVALID")
            if not set(spec.dependencies).issubset(seen):
                raise ModuleLifecycleError("MODULE_PLAN_ORDER_INVALID")
            seen.add(spec.name)
        if set(adapters) != set(names):
            raise ModuleLifecycleError("MODULE_ADAPTER_SET_MISMATCH")
        for name, adapter in adapters.items():
            if not isinstance(name, str) or not isinstance(adapter, ModuleLifecycleAdapter):
                raise ModuleLifecycleError("MODULE_ADAPTER_INVALID")
            if not all(callable(item) for item in (
                adapter.start, adapter.stop, adapter.health_check
            )):
                raise ModuleLifecycleError("MODULE_ADAPTER_INVALID")
        self._specs = {spec.name: spec for spec in specs}
        self._dependencies = {spec.name: spec.dependencies for spec in specs}
        self._adapters = dict(adapters)
        self._states = {name: ModuleRuntimeState.PENDING for name in names}
        self._failures: dict[str, str | None] = {name: None for name in names}
        self._started_order: list[str] = []
        self._state = ModuleRuntimeState.STOPPED
        self._lock = threading.RLock()

    @property
    def snapshot(self) -> ModuleLifecycleSnapshot:
        with self._lock:
            return ModuleLifecycleSnapshot(
                state=self._state,
                modules=tuple(
                    ModuleRuntimeSnapshot(
                        name=name,
                        state=self._states[name],
                        required=self._specs[name].required,
                        failure_code=self._failures[name],
                    )
                    for name in self._specs
                ),
                started_order=tuple(self._started_order),
            )

    @staticmethod
    def _invoke(callback: Callable[[], bool]) -> bool:
        try:
            return callback() is True
        except Exception:
            return False

    def _fail(self, name: str, code: str) -> None:
        self._states[name] = ModuleRuntimeState.FAILED
        self._failures[name] = code

    def start(self) -> ModuleLifecycleSnapshot:
        with self._lock:
            if self._state is not ModuleRuntimeState.STOPPED:
                raise ModuleLifecycleError("MODULE_START_STATE_INVALID")
            self._state = ModuleRuntimeState.STARTING
            for name, spec in self._specs.items():
                if any(self._states[dep] is not ModuleRuntimeState.RUNNING
                       for dep in self._dependencies[name]):
                    self._states[name] = ModuleRuntimeState.BLOCKED
                    self._failures[name] = "MODULE_DEPENDENCY_UNAVAILABLE"
                    continue
                self._states[name] = ModuleRuntimeState.STARTING
                if self._invoke(self._adapters[name].start):
                    self._states[name] = ModuleRuntimeState.RUNNING
                    self._started_order.append(name)
                else:
                    # A failed start may have partially acquired resources; retain
                    # it in teardown order so stop() gets an explicit cleanup chance.
                    self._started_order.append(name)
                    self._fail(name, "MODULE_START_FAILED")
            required_failure = any(
                self._specs[name].required
                and state in {ModuleRuntimeState.FAILED, ModuleRuntimeState.BLOCKED}
                for name, state in self._states.items()
            )
            any_failure = any(
                state in {ModuleRuntimeState.FAILED, ModuleRuntimeState.BLOCKED}
                for state in self._states.values()
            )
            self._state = (
                ModuleRuntimeState.FAILED if required_failure
                else ModuleRuntimeState.DEGRADED if any_failure
                else ModuleRuntimeState.RUNNING
            )
            return self.snapshot

    def probe_health(self, name: str) -> bool:
        """Run one adapter health probe for a currently running module."""
        with self._lock:
            if name not in self._states or self._states[name] is not ModuleRuntimeState.RUNNING:
                raise ModuleLifecycleError("MODULE_HEALTH_STATE_INVALID")
            return self._invoke(self._adapters[name].health_check)

    def mark_unhealthy(self, name: str, failure_code: str = "MODULE_HEALTH_CHECK_FAILED") -> ModuleLifecycleSnapshot:
        if not isinstance(failure_code, str) or _FAILURE_CODE.fullmatch(failure_code) is None:
            raise ModuleLifecycleError("MODULE_FAILURE_CODE_INVALID")
        with self._lock:
            if name not in self._states or self._states[name] is not ModuleRuntimeState.RUNNING:
                raise ModuleLifecycleError("MODULE_HEALTH_STATE_INVALID")
            self._fail(name, failure_code)
            for candidate in self._specs:
                if self._states[candidate] is ModuleRuntimeState.RUNNING and any(
                    self._states[dep] is not ModuleRuntimeState.RUNNING
                    for dep in self._dependencies[candidate]
                ):
                    self._states[candidate] = ModuleRuntimeState.DEGRADED
                    self._failures[candidate] = "MODULE_DEPENDENCY_UNHEALTHY"
            required_unhealthy = any(
                self._specs[module_name].required
                and state in {ModuleRuntimeState.FAILED, ModuleRuntimeState.DEGRADED, ModuleRuntimeState.BLOCKED}
                for module_name, state in self._states.items()
            )
            self._state = (
                ModuleRuntimeState.FAILED if required_unhealthy
                else ModuleRuntimeState.DEGRADED
            )
            return self.snapshot

    def stop(self) -> ModuleLifecycleSnapshot:
        with self._lock:
            if self._state is ModuleRuntimeState.STOPPED:
                return self.snapshot
            self._state = ModuleRuntimeState.STOPPING
            stop_failed = False
            for name in reversed(self._started_order):
                if self._states[name] not in {
                    ModuleRuntimeState.RUNNING, ModuleRuntimeState.DEGRADED,
                    ModuleRuntimeState.FAILED,
                }:
                    continue
                self._states[name] = ModuleRuntimeState.STOPPING
                if self._invoke(self._adapters[name].stop):
                    self._states[name] = ModuleRuntimeState.STOPPED
                    self._failures[name] = None
                else:
                    self._fail(name, "MODULE_STOP_FAILED")
                    stop_failed = True
            if stop_failed:
                self._state = ModuleRuntimeState.DEGRADED
            else:
                for name, state in tuple(self._states.items()):
                    if state in {ModuleRuntimeState.PENDING, ModuleRuntimeState.BLOCKED}:
                        self._states[name] = ModuleRuntimeState.STOPPED
                        self._failures[name] = None
                self._started_order = [
                    name for name in self._started_order
                    if self._states[name] is not ModuleRuntimeState.STOPPED
                ]
                self._state = ModuleRuntimeState.STOPPED
            return self.snapshot
