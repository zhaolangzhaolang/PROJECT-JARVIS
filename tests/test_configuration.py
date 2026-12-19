"""Tests for strict inert Core configuration parsing."""
import unittest

from jarvis_core.configuration import CoreConfiguration, CoreConfigurationError


class CoreConfigurationTests(unittest.TestCase):
    def test_parses_detached_immutable_configuration(self):
        source = {
            "schema_version": 1,
            "database_path": "data/jarvis.sqlite",
            "policy_path": "config/policy.json",
            "optional_modules": ["model_router"],
            "log_level": "WARNING",
            "max_background_workers": 2,
            "max_memory_mb": 3072,
        }
        config = CoreConfiguration.from_mapping(source)
        source["optional_modules"].append("desktop_shell")
        self.assertEqual(config.optional_modules, ("model_router",))
        self.assertEqual(config.max_background_workers, 2)
        self.assertEqual(config.max_memory_mb, 3072)

    def test_defaults_do_not_select_optional_modules_or_workers(self):
        config = CoreConfiguration.from_mapping({
            "database_path": "db.sqlite",
            "policy_path": "policy.json",
        })
        self.assertEqual(config.optional_modules, ())
        self.assertEqual(config.max_background_workers, 1)
        self.assertEqual(config.max_memory_mb, 2048)

    def test_rejects_unknown_fields_and_missing_paths(self):
        invalid = (
            {"database_path": "db", "policy_path": "policy", "plugin_path": "x"},
            {"database_path": "db"},
            {"database_path": "", "policy_path": "policy"},
        )
        for values in invalid:
            with self.subTest(values=values), self.assertRaises(CoreConfigurationError):
                CoreConfiguration.from_mapping(values)

    def test_rejects_plugin_names_and_required_module_overrides(self):
        for modules in (["third_party_plugin"], ["database"], ["model_router", "model_router"]):
            with self.subTest(modules=modules), self.assertRaises(CoreConfigurationError):
                CoreConfiguration.from_mapping({
                    "database_path": "db", "policy_path": "policy",
                    "optional_modules": modules,
                })

    def test_rejects_boolean_and_out_of_range_resource_limits(self):
        cases = (
            {"max_background_workers": True},
            {"max_background_workers": 5},
            {"max_memory_mb": False},
            {"max_memory_mb": 8192},
        )
        for override in cases:
            values = {"database_path": "db", "policy_path": "policy", **override}
            with self.subTest(override=override), self.assertRaises(CoreConfigurationError):
                CoreConfiguration.from_mapping(values)

    def test_direct_constructor_cannot_bypass_validation_or_retain_mutable_modules(self):
        with self.assertRaises(CoreConfigurationError):
            CoreConfiguration(1, "db", "policy", ["model_router"])
        with self.assertRaises(CoreConfigurationError):
            CoreConfiguration(1, "db", "policy", ("third_party_plugin",))

    def test_rejects_invalid_schema_and_log_level(self):
        cases = ({"schema_version": True}, {"schema_version": 2}, {"log_level": "TRACE"})
        for override in cases:
            values = {"database_path": "db", "policy_path": "policy", **override}
            with self.subTest(override=override), self.assertRaises(CoreConfigurationError):
                CoreConfiguration.from_mapping(values)


if __name__ == "__main__":
    unittest.main()
