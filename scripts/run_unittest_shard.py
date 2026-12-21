#!/usr/bin/env python3
"""Execute one deterministic unittest module shard."""
from __future__ import annotations

import argparse
import sys
import unittest
from pathlib import Path

from plan_unittest_shards import build_plan


def _count_tests(suite: unittest.TestSuite) -> int:
    total = 0
    for item in suite:
        total += _count_tests(item) if isinstance(item, unittest.TestSuite) else 1
    return total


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
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for module_name in shard["modules"]:
        suite.addTests(loader.loadTestsFromName(module_name))

    actual_count = _count_tests(suite)
    expected_count = int(shard["test_count"])
    if actual_count != expected_count:
        raise RuntimeError(
            f"shard discovery drift: planned {expected_count}, loaded {actual_count}"
        )
    print(
        f"Running shard {shard_index + 1}/{shard_count}: "
        f"{actual_count} tests across {len(shard['modules'])} modules"
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return result.wasSuccessful()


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
