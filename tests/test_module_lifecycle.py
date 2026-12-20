"""Tests for explicit Core module lifecycle management."""
import unittest

from jarvis_core.module_registry import default_core_module_registry
from jarvis_core.module_lifecycle import (
    ModuleLifecycleAdapter, ModuleLifecycleError, ModuleLifecycleManager,
    ModuleRuntimeState,
)


class ModuleLifecycleManagerTests(unittest.TestCase):
    def _manager(self, fail_start=(), fail_stop=()):
        plan = default_core_module_registry().plan(("model_router",))
        events = []
        adapters = {}
        for spec in plan.ordered_modules:
            name = spec.name
            adapters[name] = ModuleLifecycleAdapter(
                start=lambda n=name: events.append(("start", n)) is None and n not in fail_start,
                stop=lambda n=name: events.append(("stop", n)) is None and n not in fail_stop,
                health_check=lambda: True,
            )
        return ModuleLifecycleManager(plan, adapters), events, plan

    def test_starts_in_dependency_order_and_stops_in_reverse(self):
        manager, events, plan = self._manager()
        started = manager.start()
        self.assertEqual(started.state, ModuleRuntimeState.RUNNING)
        self.assertEqual(started.started_order, tuple(s.name for s in plan.ordered_modules))
        stopped = manager.stop()
        self.assertEqual(stopped.state, ModuleRuntimeState.STOPPED)
        stop_names = [name for action, name in events if action == "stop"]
        self.assertEqual(stop_names, list(reversed(started.started_order)))

    def test_failed_optional_module_degrades_without_blocking_independent_modules(self):
        manager, _, plan = self._manager(fail_start={"model_router"})
        snapshot = manager.start()
        states = {item.name: item.state for item in snapshot.modules}
        self.assertEqual(snapshot.state, ModuleRuntimeState.DEGRADED)
        self.assertEqual(states["model_router"], ModuleRuntimeState.FAILED)
        self.assertEqual(states["task_engine"], ModuleRuntimeState.RUNNING)

    def test_required_module_failure_fails_the_module_runtime(self):
        manager, _, _ = self._manager(fail_start={"database"})
        snapshot = manager.start()
        self.assertEqual(snapshot.state, ModuleRuntimeState.FAILED)

    def test_failed_dependency_blocks_dependents(self):
        manager, _, _ = self._manager(fail_start={"database"})
        snapshot = manager.start()
        states = {item.name: item.state for item in snapshot.modules}
        self.assertEqual(states["database"], ModuleRuntimeState.FAILED)
        self.assertEqual(states["audit"], ModuleRuntimeState.BLOCKED)
        self.assertEqual(states["lifecycle"], ModuleRuntimeState.BLOCKED)

    def test_health_failure_degrades_dependents(self):
        manager, _, _ = self._manager()
        manager.start()
        snapshot = manager.mark_unhealthy("policy")
        states = {item.name: item.state for item in snapshot.modules}
        self.assertEqual(states["policy"], ModuleRuntimeState.FAILED)
        self.assertEqual(states["task_engine"], ModuleRuntimeState.DEGRADED)
        self.assertEqual(snapshot.state, ModuleRuntimeState.FAILED)

    def test_rejects_missing_or_extra_adapters(self):
        plan = default_core_module_registry().plan()
        with self.assertRaisesRegex(ModuleLifecycleError, "MODULE_ADAPTER_SET_MISMATCH"):
            ModuleLifecycleManager(plan, {})

    def test_requires_literal_true_from_adapters(self):
        plan = default_core_module_registry().plan()
        adapters = {
            spec.name: ModuleLifecycleAdapter(
                start=lambda: 1, stop=lambda: True, health_check=lambda: True
            )
            for spec in plan.ordered_modules
        }
        snapshot = ModuleLifecycleManager(plan, adapters).start()
        self.assertEqual(snapshot.state, ModuleRuntimeState.FAILED)
        self.assertTrue(all(
            x.state in {ModuleRuntimeState.FAILED, ModuleRuntimeState.BLOCKED}
            for x in snapshot.modules
        ))
        self.assertTrue(any(x.state is ModuleRuntimeState.FAILED for x in snapshot.modules))
        self.assertTrue(any(x.state is ModuleRuntimeState.BLOCKED for x in snapshot.modules))

    def test_stop_failure_retains_degraded_state_for_retry(self):
        plan = default_core_module_registry().plan()
        fail = {"audit"}
        adapters = {
            spec.name: ModuleLifecycleAdapter(
                start=lambda: True,
                stop=lambda n=spec.name: n not in fail,
                health_check=lambda: True,
            )
            for spec in plan.ordered_modules
        }
        manager = ModuleLifecycleManager(plan, adapters)
        manager.start()
        snapshot = manager.stop()
        self.assertEqual(snapshot.state, ModuleRuntimeState.DEGRADED)
        self.assertEqual(
            {x.name: x.state for x in snapshot.modules}["audit"],
            ModuleRuntimeState.FAILED,
        )
        fail.clear()
        self.assertEqual(manager.stop().state, ModuleRuntimeState.STOPPED)

    def test_failed_start_still_receives_teardown_attempt(self):
        calls = []
        plan = default_core_module_registry().plan(("model_router",))
        adapters = {
            spec.name: ModuleLifecycleAdapter(
                start=(lambda n=spec.name: calls.append(("start", n)) is None and n != "model_router"),
                stop=(lambda n=spec.name: calls.append(("stop", n)) is None and True),
                health_check=lambda: True,
            )
            for spec in plan.ordered_modules
        }
        manager = ModuleLifecycleManager(plan, adapters)
        manager.start()
        manager.stop()
        self.assertIn(("stop", "model_router"), calls)
        self.assertEqual(manager.snapshot.state, ModuleRuntimeState.STOPPED)

    def test_start_is_not_implicitly_repeatable(self):
        manager, _, _ = self._manager()
        manager.start()
        with self.assertRaisesRegex(ModuleLifecycleError, "MODULE_START_STATE_INVALID"):
            manager.start()


if __name__ == "__main__":
    unittest.main()
