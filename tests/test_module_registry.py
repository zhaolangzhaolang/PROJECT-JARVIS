"""Tests for the immutable Core module dependency registry."""
import unittest

from jarvis_core.module_registry import (
    CoreModuleRegistry, CoreModuleSpec, ModulePhase, ModuleRegistryError,
    default_core_module_registry,
)


class CoreModuleRegistryTests(unittest.TestCase):
    def test_default_catalog_plan_excludes_optional_modules(self):
        registry = default_core_module_registry()
        plan = registry.plan()
        names = tuple(spec.name for spec in plan.ordered_modules)
        self.assertIn("task_engine", names)
        self.assertNotIn("model_router", names)
        self.assertNotIn("skill_runtime", names)
        self.assertNotIn("desktop_shell", names)
        self.assertLess(names.index("configuration"), names.index("policy"))
        self.assertLess(names.index("database"), names.index("audit"))
        self.assertLess(names.index("audit"), names.index("lifecycle"))
        self.assertLess(names.index("policy"), names.index("task_engine"))

    def test_required_modules_are_included_when_requesting_optional_module(self):
        plan = default_core_module_registry().plan(("model_router",))
        names = {spec.name for spec in plan.ordered_modules}
        self.assertIn("model_router", names)
        self.assertIn("policy", names)
        self.assertIn("database", names)
        self.assertIn("task_engine", names)
        self.assertNotIn("skill_runtime", names)
        self.assertNotIn("desktop_shell", names)

    def test_dependencies_are_added_transitively(self):
        registry = CoreModuleRegistry((
            CoreModuleSpec("base", ModulePhase.CONFIGURATION),
            CoreModuleSpec("security", ModulePhase.SECURITY, ("base",)),
            CoreModuleSpec("adapter", ModulePhase.ADAPTER, ("security",), required=False),
        ))
        plan = registry.plan(("adapter",))
        self.assertEqual(
            tuple(item.name for item in plan.ordered_modules),
            ("base", "security", "adapter"),
        )

    def test_rejects_duplicate_missing_self_and_cyclic_dependencies(self):
        cases = (
            (CoreModuleSpec("a", ModulePhase.CONFIGURATION),
             CoreModuleSpec("a", ModulePhase.CONFIGURATION)),
            (CoreModuleSpec("a", ModulePhase.CONFIGURATION, ("missing",)),),
            (CoreModuleSpec("a", ModulePhase.CONFIGURATION, ("a",)),),
            (CoreModuleSpec("a", ModulePhase.CONFIGURATION, ("b",)),
             CoreModuleSpec("b", ModulePhase.CONFIGURATION, ("a",))),
        )
        for specs in cases:
            with self.subTest(specs=specs), self.assertRaises(ModuleRegistryError):
                CoreModuleRegistry(specs)

    def test_rejects_later_phase_dependency(self):
        with self.assertRaisesRegex(ModuleRegistryError, "MODULE_PHASE_ORDER_INVALID"):
            CoreModuleRegistry((
                CoreModuleSpec("late", ModulePhase.ADAPTER),
                CoreModuleSpec("early", ModulePhase.SECURITY, ("late",)),
            ))

    def test_rejects_untrusted_or_malformed_catalog_metadata(self):
        invalid_specs = (
            (object(),),
            (CoreModuleSpec("Bad Name", ModulePhase.CONFIGURATION),),
            (CoreModuleSpec("a", ModulePhase.CONFIGURATION, ("a", "a")),),
            (CoreModuleSpec("a", ModulePhase.CONFIGURATION, required=1),),
            (CoreModuleSpec("a", 0),),
            (CoreModuleSpec("a", ModulePhase.CONFIGURATION, ["x"]),),
        )
        for specs in invalid_specs:
            with self.subTest(specs=specs), self.assertRaises(ModuleRegistryError):
                CoreModuleRegistry(specs)

    def test_plan_rejects_unknown_and_duplicate_requests(self):
        registry = default_core_module_registry()
        with self.assertRaisesRegex(ModuleRegistryError, "MODULE_NOT_REGISTERED"):
            registry.plan(("not_a_module",))
        with self.assertRaisesRegex(ModuleRegistryError, "MODULE_PLAN_DUPLICATE"):
            registry.plan(("model_router", "model_router"))

    def test_catalog_is_not_mutable_or_dynamically_extendable(self):
        registry = default_core_module_registry()
        with self.assertRaises(AttributeError):
            registry.register(CoreModuleSpec("injected", ModulePhase.ADAPTER))
        self.assertNotIn("injected", registry.names)


if __name__ == "__main__":
    unittest.main()
