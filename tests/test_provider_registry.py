import unittest
from threading import Event, Thread
from dataclasses import FrozenInstanceError

from jarvis_core.provider_registry import ProviderRegistry
from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass


def provider(provider_id="local-a", *, enabled=True, priority=10, revision=1):
    return ModelProvider(
        provider_id, ProviderEndpointClass.LOCAL, ("model-main",),
        frozenset({"structured_output"}), frozenset({"text"}),
        enabled=enabled, priority=priority, config_revision=revision,
    )


class ProviderRegistryTests(unittest.TestCase):
    def test_register_get_list_and_snapshot_are_deterministic(self):
        registry = ProviderRegistry()
        registry.register(provider("local-z"))
        snapshot = registry.register(provider("local-a"))
        self.assertEqual([item.provider_id for item in registry.list()],
                         ["local-a", "local-z"])
        self.assertEqual(snapshot.revision, 2)
        self.assertEqual([item.provider_id for item in snapshot.providers],
                         ["local-a", "local-z"])
        with self.assertRaises(FrozenInstanceError):
            snapshot.revision = 99

    def test_duplicate_registration_is_rejected(self):
        registry = ProviderRegistry((provider(),))
        with self.assertRaisesRegex(ValueError, "ALREADY_REGISTERED"):
            registry.register(provider())

    def test_replace_increments_provider_and_registry_revisions(self):
        registry = ProviderRegistry((provider(),))
        result = registry.replace(provider(priority=1, revision=900))
        self.assertEqual(result.revision, 2)
        self.assertEqual(result.providers[0].priority, 1)
        self.assertEqual(result.providers[0].config_revision, 2)

    def test_enable_disable_are_versioned_and_idempotent(self):
        registry = ProviderRegistry((provider(),))
        disabled = registry.set_enabled("local-a", False)
        self.assertFalse(disabled.providers[0].enabled)
        self.assertEqual(disabled.providers[0].config_revision, 2)
        unchanged = registry.set_enabled("local-a", False)
        self.assertEqual(unchanged.revision, disabled.revision)
        enabled = registry.set_enabled("local-a", True)
        self.assertTrue(enabled.providers[0].enabled)
        self.assertEqual(enabled.providers[0].config_revision, 3)

    def test_remove_and_unknown_ids(self):
        registry = ProviderRegistry((provider(),))
        removed = registry.remove("local-a")
        self.assertEqual(removed.providers, ())
        with self.assertRaisesRegex(KeyError, "NOT_FOUND"):
            registry.get("local-a")
        with self.assertRaisesRegex(KeyError, "NOT_FOUND"):
            registry.remove("missing")

    def test_guard_pins_snapshot_until_core_operation_finishes(self):
        registry = ProviderRegistry((provider(),))
        entered = Event()
        release = Event()
        updated = Event()

        def guarded_operation():
            with registry.guard() as snapshot:
                self.assertEqual(snapshot.revision, 1)
                entered.set()
                self.assertTrue(release.wait(2))

        def update_registry():
            self.assertTrue(entered.wait(2))
            registry.set_enabled("local-a", False)
            updated.set()

        worker = Thread(target=guarded_operation)
        updater = Thread(target=update_registry)
        worker.start()
        updater.start()
        self.assertTrue(entered.wait(2))
        self.assertFalse(updated.wait(0.05))
        release.set()
        worker.join(2)
        updater.join(2)
        self.assertFalse(worker.is_alive())
        self.assertFalse(updater.is_alive())
        self.assertTrue(updated.is_set())
        self.assertEqual(registry.revision, 2)

    def test_invalid_types_are_rejected(self):
        registry = ProviderRegistry()
        with self.assertRaises(TypeError):
            registry.register(object())
        with self.assertRaises(ValueError):
            registry.set_enabled("missing", 1)


if __name__ == "__main__":
    unittest.main()
