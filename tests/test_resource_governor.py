"""Tests for Core in-memory resource budget reservations."""
import unittest

from jarvis_core.resource_governor import ResourceGovernor, ResourceGovernorError


class ResourceGovernorTests(unittest.TestCase):
    def test_reserves_and_releases_worker_and_memory_budgets(self):
        governor = ResourceGovernor(max_workers=2, max_memory_mb=1024)
        first = governor.reserve("model_router", memory_mb=512)
        second = governor.reserve("voice_interface", memory_mb=256)
        self.assertEqual(governor.snapshot.active_workers, 2)
        self.assertEqual(governor.snapshot.reserved_memory_mb, 768)
        snapshot = governor.release(first)
        self.assertEqual(snapshot.active_workers, 1)
        self.assertEqual(snapshot.reserved_memory_mb, 256)
        governor.release(second)
        self.assertEqual(governor.snapshot.active_workers, 0)

    def test_rejects_worker_and_memory_budget_exhaustion(self):
        governor = ResourceGovernor(max_workers=1, max_memory_mb=512)
        lease = governor.reserve("task_engine", memory_mb=512)
        with self.assertRaisesRegex(ResourceGovernorError, "RESOURCE_WORKER_BUDGET_EXHAUSTED"):
            governor.reserve("voice_interface", memory_mb=0)
        governor.release(lease)
        with self.assertRaisesRegex(ResourceGovernorError, "RESOURCE_MEMORY_BUDGET_EXHAUSTED"):
            governor.reserve("model_router", memory_mb=513)

    def test_zero_workers_disables_admission(self):
        governor = ResourceGovernor(max_workers=0, max_memory_mb=1024)
        with self.assertRaisesRegex(ResourceGovernorError, "RESOURCE_WORKER_BUDGET_EXHAUSTED"):
            governor.reserve("task_engine", memory_mb=1)

    def test_rejects_boolean_limits_and_requests(self):
        with self.assertRaises(ResourceGovernorError):
            ResourceGovernor(max_workers=True, max_memory_mb=1024)
        governor = ResourceGovernor(max_workers=1, max_memory_mb=1024)
        with self.assertRaises(ResourceGovernorError):
            governor.reserve("task_engine", memory_mb=True)

    def test_lease_cannot_be_forged_or_released_twice(self):
        governor = ResourceGovernor(max_workers=1, max_memory_mb=1024)
        lease = governor.reserve("task_engine", memory_mb=10)
        from jarvis_core.resource_governor import ResourceLease
        with self.assertRaisesRegex(ResourceGovernorError, "RESOURCE_LEASE_NOT_OWNED"):
            governor.release(ResourceLease(lease.lease_id, "task_engine", 10))
        governor.release(lease)
        with self.assertRaisesRegex(ResourceGovernorError, "RESOURCE_LEASE_NOT_OWNED"):
            governor.release(lease)


if __name__ == "__main__":
    unittest.main()
