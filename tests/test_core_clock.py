import unittest
from datetime import datetime, timedelta, timezone

from jarvis_core.core_clock import (
    CoreClock, CoreClockError, CoreClockHealth,
)


class Sources:
    def __init__(self, wall, monotonic):
        self.wall_values = iter(wall)
        self.monotonic_values = iter(monotonic)

    def wall(self):
        return next(self.wall_values)

    def monotonic(self):
        return next(self.monotonic_values)


class CoreClockTests(unittest.TestCase):
    def make_clock(self, wall, monotonic, tolerance=5_000_000_000):
        source = Sources(wall, monotonic)
        return CoreClock(
            adjustment_tolerance_ns=tolerance,
            _wall_source=source.wall,
            _monotonic_source=source.monotonic,
        )

    def test_pairs_utc_and_monotonic_readings(self):
        instant = datetime(2026, 12, 20, 12, 0, tzinfo=timezone(timedelta(hours=8)))
        clock = self.make_clock([instant], [123])
        reading = clock.read()
        self.assertEqual(reading.utc_now, "2026-12-20T04:00:00.000000Z")
        self.assertEqual(reading.monotonic_ns, 123)
        self.assertEqual(reading.health, CoreClockHealth.HEALTHY)
        clock.require_healthy()

    def test_naive_wall_time_fails_closed_and_latches_unavailable(self):
        clock = self.make_clock([datetime(2026, 12, 20)], [1, 2])
        with self.assertRaisesRegex(CoreClockError, "CLOCK_WALL_TIME_INVALID"):
            clock.read()
        self.assertEqual(clock.health, CoreClockHealth.UNAVAILABLE)
        with self.assertRaisesRegex(CoreClockError, "CLOCK_UNAVAILABLE"):
            clock.read()

    def test_wall_clock_rollback_latches_unhealthy(self):
        start = datetime(2026, 12, 20, tzinfo=timezone.utc)
        clock = self.make_clock(
            [start, start - timedelta(seconds=10)],
            [1_000_000_000, 2_000_000_000],
        )
        self.assertEqual(clock.read().health, CoreClockHealth.HEALTHY)
        self.assertEqual(clock.read().health, CoreClockHealth.ROLLBACK_SUSPECTED)
        with self.assertRaisesRegex(CoreClockError, "CLOCK_NOT_HEALTHY"):
            clock.require_healthy()

    def test_forward_discontinuity_latches_unhealthy(self):
        start = datetime(2026, 12, 20, tzinfo=timezone.utc)
        clock = self.make_clock(
            [start, start + timedelta(seconds=20)],
            [1_000_000_000, 2_000_000_000],
        )
        clock.read()
        self.assertEqual(clock.read().health, CoreClockHealth.ROLLBACK_SUSPECTED)

    def test_small_wall_clock_adjustment_within_tolerance_is_accepted(self):
        start = datetime(2026, 12, 20, tzinfo=timezone.utc)
        clock = self.make_clock(
            [start, start + timedelta(seconds=2, milliseconds=500)],
            [1_000_000_000, 3_000_000_000],
            tolerance=1_000_000_000,
        )
        clock.read()
        self.assertEqual(clock.read().health, CoreClockHealth.HEALTHY)

    def test_non_advancing_monotonic_clock_latches_unhealthy(self):
        start = datetime(2026, 12, 20, tzinfo=timezone.utc)
        clock = self.make_clock([start, start + timedelta(seconds=1)], [100, 100])
        clock.read()
        self.assertEqual(clock.read().health, CoreClockHealth.ROLLBACK_SUSPECTED)

    def test_clock_health_is_latched_after_anomaly(self):
        start = datetime(2026, 12, 20, tzinfo=timezone.utc)
        clock = self.make_clock(
            [start, start - timedelta(seconds=10), start + timedelta(seconds=30)],
            [1_000_000_000, 2_000_000_000, 3_000_000_000],
        )
        clock.read()
        clock.read()
        self.assertEqual(clock.read().health, CoreClockHealth.ROLLBACK_SUSPECTED)
        with self.assertRaisesRegex(CoreClockError, "CLOCK_NOT_HEALTHY"):
            clock.require_healthy()

    def test_invalid_tolerance_and_monotonic_values_rejected(self):
        with self.assertRaisesRegex(ValueError, "CLOCK_TOLERANCE_INVALID"):
            CoreClock(adjustment_tolerance_ns=True)
        clock = self.make_clock(
            [datetime(2026, 12, 20, tzinfo=timezone.utc)],
            [True],
        )
        with self.assertRaisesRegex(CoreClockError, "CLOCK_MONOTONIC_INVALID"):
            clock.read()
        self.assertEqual(clock.health, CoreClockHealth.UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
