"""Explicit, polling-only health monitor for Core-managed modules.

No background thread or timer is created. The Core owner decides when to
poll, and health probes are the trusted adapter callbacks already bound to
the lifecycle manager.
"""
from __future__ import annotations

from dataclasses import dataclass

from jarvis_core.module_lifecycle import (
    ModuleLifecycleError, ModuleLifecycleManager, ModuleRuntimeState,
)


@dataclass(frozen=True)
class ModuleHealthResult:
    name: str
    healthy: bool
    failure_code: str | None


@dataclass(frozen=True)
class ModuleHealthSnapshot:
    results: tuple[ModuleHealthResult, ...]
    degraded_modules: tuple[str, ...]


class ModuleHealthMonitor:
    """Poll currently running modules and isolate failed dependencies."""

    def __init__(self, lifecycle: ModuleLifecycleManager) -> None:
        if not isinstance(lifecycle, ModuleLifecycleManager):
            raise ModuleLifecycleError("HEALTH_MONITOR_MANAGER_INVALID")
        self._lifecycle = lifecycle

    def check_once(self) -> ModuleHealthSnapshot:
        results: list[ModuleHealthResult] = []
        for module in self._lifecycle.snapshot.modules:
            current = {
                item.name: item.state for item in self._lifecycle.snapshot.modules
            }
            if current.get(module.name) is not ModuleRuntimeState.RUNNING:
                continue
            try:
                healthy = self._lifecycle.probe_health(module.name)
            except ModuleLifecycleError:
                raise
            if healthy:
                results.append(ModuleHealthResult(module.name, True, None))
            else:
                self._lifecycle.mark_unhealthy(
                    module.name, "MODULE_HEALTH_CHECK_FAILED"
                )
                results.append(ModuleHealthResult(
                    module.name, False, "MODULE_HEALTH_CHECK_FAILED"
                ))
        snapshot = self._lifecycle.snapshot
        degraded = tuple(
            item.name for item in snapshot.modules
            if item.state in {
                ModuleRuntimeState.FAILED, ModuleRuntimeState.DEGRADED,
                ModuleRuntimeState.BLOCKED,
            }
        )
        return ModuleHealthSnapshot(tuple(results), degraded)
