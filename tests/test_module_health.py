"""Tests for explicit polling-only module health monitoring."""
import unittest

from jarvis_core.module_registry import default_core_module_registry
from jarvis_core.module_lifecycle import ModuleLifecycleAdapter, ModuleLifecycleManager, ModuleRuntimeState
from jarvis_core.module_health import ModuleHealthMonitor


class ModuleHealthMonitorTests(unittest.TestCase):
    def _manager(self, unhealthy=()):
        plan = default_core_module_registry().plan(("model_router",))
        probes = []
        adapters = {}
        for spec in plan.ordered_modules:
            name = spec.name
            adapters[name] = ModuleLifecycleAdapter(
                start=lambda: True,
                stop=lambda: True,
                health_check=lambda n=name: probes.append(n) is None and n not in unhealthy,
            )
        return ModuleLifecycleManager(plan, adapters), probes

    def test_check_once_probes_running_modules_only(self):
        manager, probes = self._manager()
        manager.start()
        result = ModuleHealthMonitor(manager).check_once()
        self.assertTrue(all(item.healthy for item in result.results))
        self.assertEqual(set(probes), set(manager.snapshot.started_order))
        self.assertEqual(result.degraded_modules, ())

    def test_unhealthy_module_isolated_and_dependents_degraded(self):
        manager, _ = self._manager(unhealthy={"policy"})
        manager.start()
        result = ModuleHealthMonitor(manager).check_once()
        states = {item.name: item.state for item in manager.snapshot.modules}
        self.assertIn("policy", result.degraded_modules)
        self.assertEqual(states["policy"], ModuleRuntimeState.FAILED)
        self.assertEqual(states["task_engine"], ModuleRuntimeState.DEGRADED)
        self.assertIn("database", manager.snapshot.started_order)

    def test_monitor_does_not_create_background_threads(self):
        manager, _ = self._manager()
        monitor = ModuleHealthMonitor(manager)
        self.assertEqual(manager.snapshot.state, ModuleRuntimeState.STOPPED)
        self.assertEqual(monitor.check_once().results, ())


if __name__ == "__main__":
    unittest.main()
