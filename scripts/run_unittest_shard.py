#!/usr/bin/env python3
"""Execute one deterministic unittest test-class shard."""
from __future__ import annotations

import argparse
import faulthandler
import math
import os
import sys
import time
import unittest
from pathlib import Path

from plan_unittest_shards import _iter_tests, _test_class_id, build_plan


def _count_tests(suite: unittest.TestSuite) -> int:
    return sum(
        _count_tests(item) if isinstance(item, unittest.TestSuite) else 1
        for item in suite
    )


class ProgressTextTestResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._started_at: dict[unittest.TestCase, float] = {}
        try:
            self._slow_test_seconds = float(os.environ.get("JARVIS_SLOW_TEST_SECONDS", "60"))
        except ValueError as exc:
            raise ValueError("JARVIS_SLOW_TEST_SECONDS must be a positive number") from exc
        if not math.isfinite(self._slow_test_seconds) or self._slow_test_seconds <= 0:
            raise ValueError("JARVIS_SLOW_TEST_SECONDS must be a positive number")

    def startTest(self, test):
        self._started_at[test] = time.monotonic()
        self.stream.writeln(f"START {test.id()}")
        self.stream.flush()
        super().startTest(test)

    def stopTest(self, test):
        started = self._started_at.pop(test, None)
        if started is not None:
            elapsed = time.monotonic() - started
            self.stream.writeln(f"END {test.id()} ({elapsed:.3f}s)")
            if elapsed >= self._slow_test_seconds:
                self.stream.writeln(
                    f"SLOW_TEST {test.id()} elapsed={elapsed:.3f}s "
                    f"threshold={self._slow_test_seconds:.3f}s"
                )
            self.stream.flush()
        super().stopTest(test)


class ProgressTextTestRunner(unittest.TextTestRunner):
    resultclass = ProgressTextTestResult


def run_shard(tests_dir: Path, shard_count: int, shard_index: int) -> bool:
    tests_dir = tests_dir.resolve()
    if not tests_dir.is_dir():
        raise ValueError(f"test directory does not exist: {tests_dir}")
    repository_root = tests_dir.parent
    for entry in (str(repository_root), str(tests_dir)):
        if entry not in sys.path:
            sys.path.insert(0, entry)

    plan = build_plan(tests_dir, shard_count)
    if isinstance(shard_index, bool) or not 0 <= shard_index < shard_count:
        raise ValueError(f"shard index must be between 0 and {shard_count - 1}")
    shard = plan["shards"][shard_index]
    selected_classes = set(shard["test_classes"])

    loader = unittest.TestLoader()
    discovered = loader.discover(start_dir=str(tests_dir), pattern="test*.py")
    if loader.errors:
        details = "\n".join(loader.errors)
        raise RuntimeError(f"unittest discovery reported errors:\n{details}")
    selected_tests = [
        test for test in _iter_tests(discovered)
        if _test_class_id(test) in selected_classes
    ]
    suite = unittest.TestSuite(selected_tests)

    actual_count = _count_tests(suite)
    expected_count = int(shard["test_count"])
    if actual_count != expected_count:
        raise RuntimeError(
            f"shard discovery drift: planned {expected_count}, loaded {actual_count}"
        )
    print(
        f"Running shard {shard_index + 1}/{shard_count}: "
        f"{actual_count} tests across {len(shard['test_classes'])} classes "
        f"and {len(shard['modules'])} modules"
    )
    # Periodic all-thread snapshots make a stalled test diagnosable from CI logs.
    # The CI job timeout remains the hard stop; this timer only emits evidence.
    try:
        dump_interval = float(os.environ.get("JARVIS_STACK_DUMP_SECONDS", "180"))
    except ValueError as exc:
        raise ValueError("JARVIS_STACK_DUMP_SECONDS must be a positive number") from exc
    if not math.isfinite(dump_interval) or dump_interval <= 0:
        raise ValueError("JARVIS_STACK_DUMP_SECONDS must be a positive number")

    faulthandler.enable(file=sys.stderr, all_threads=True)
    faulthandler.dump_traceback_later(
        dump_interval, repeat=True, file=sys.stderr, exit=False
    )
    try:
        result = ProgressTextTestRunner(verbosity=0).run(suite)
        return result.wasSuccessful()
    finally:
        faulthandler.cancel_dump_traceback_later()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests-dir", type=Path, default=Path("tests"))
    parser.add_argument("--shards", type=int, default=4)
    parser.add_argument("--shard-index", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        return 0 if run_shard(args.tests_dir, args.shards, args.shard_index) else 1
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"unittest shard execution failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
