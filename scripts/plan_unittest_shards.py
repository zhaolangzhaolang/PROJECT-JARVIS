#!/usr/bin/env python3
"""Create a deterministic, discovery-aware plan for unittest module sharding.

This tool only plans shards. It does not execute tests or change the existing
unittest discovery/execution path.
"""
from __future__ import annotations

import argparse
import json
import sys
import unittest
from collections import defaultdict
from pathlib import Path
from typing import Iterable


def _iter_tests(suite: unittest.TestSuite) -> Iterable[unittest.TestCase]:
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_tests(item)
        else:
            yield item


def discover_module_test_counts(tests_dir: Path) -> dict[str, int]:
    """Use unittest discovery, including module-level load_tests hooks."""
    if not tests_dir.is_dir():
        raise ValueError(f"test directory does not exist: {tests_dir}")

    # Running this file sets sys.path[0] to scripts/, not the repository
    # root. Add the test tree parent so tests can import jarvis_core just as
    # they do under `python -m unittest discover -s tests`.
    repository_root = tests_dir.resolve().parent
    root_text = str(repository_root)
    if root_text not in sys.path:
        sys.path.insert(0, root_text)

    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(tests_dir), pattern="test*.py")
    if loader.errors:
        details = "\n".join(loader.errors)
        raise RuntimeError(f"unittest discovery reported errors:\n{details}")

    counts: dict[str, int] = defaultdict(int)
    for test in _iter_tests(suite):
        parts = test.id().rsplit(".", 2)
        if len(parts) != 3:
            raise RuntimeError(f"unexpected unittest test id: {test.id()!r}")
        counts[parts[0]] += 1
    return dict(counts)


def assign_modules_to_shards(
    module_counts: dict[str, int], shard_count: int
) -> list[dict[str, object]]:
    """Balance whole test modules using deterministic LPT assignment."""
    if not module_counts:
        raise ValueError("unittest discovery found no tests")
    if isinstance(shard_count, bool) or not isinstance(shard_count, int):
        raise ValueError("shard count must be an integer")
    if shard_count < 1 or shard_count > len(module_counts):
        raise ValueError(
            f"shard count must be between 1 and {len(module_counts)}"
        )
    if any(
        not isinstance(name, str)
        or not name
        or isinstance(count, bool)
        or not isinstance(count, int)
        or count < 0
        for name, count in module_counts.items()
    ):
        raise ValueError("module names and test counts must be valid")

    shards: list[dict[str, object]] = [
        {"index": index, "test_count": 0, "modules": []}
        for index in range(shard_count)
    ]
    ordered = sorted(module_counts.items(), key=lambda item: (-item[1], item[0]))
    for module_name, test_count in ordered:
        target = min(
            shards,
            key=lambda shard: (int(shard["test_count"]), int(shard["index"])),
        )
        target["modules"].append(module_name)
        target["test_count"] = int(target["test_count"]) + test_count

    for shard in shards:
        shard["modules"].sort()
    return shards


def build_plan(tests_dir: Path, shard_count: int) -> dict[str, object]:
    module_counts = discover_module_test_counts(tests_dir)
    shards = assign_modules_to_shards(module_counts, shard_count)
    return {
        "schema_version": 1,
        "strategy": "largest-test-count-first; least-loaded-shard; stable-index-tiebreak",
        "total_modules": len(module_counts),
        "total_tests": sum(module_counts.values()),
        "shards": [
            {
                **shard,
                "module_test_counts": {
                    name: module_counts[name] for name in shard["modules"]
                },
            }
            for shard in shards
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests-dir", type=Path, default=Path("tests"))
    parser.add_argument("--shards", type=int, default=4)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    try:
        plan = build_plan(args.tests_dir, args.shards)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"unittest shard planning failed: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        print(
            f"Discovered {plan['total_tests']} tests across "
            f"{plan['total_modules']} modules; planned {len(plan['shards'])} shards."
        )
        for shard in plan["shards"]:
            print(
                f"shard {shard['index']}: {shard['test_count']} tests, "
                f"{len(shard['modules'])} modules"
            )
            for module in shard["modules"]:
                print(f"  {module}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
