#!/usr/bin/env python3
"""Create a deterministic, discovery-aware plan for unittest test-class sharding."""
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


def _test_class_id(test: unittest.TestCase) -> str:
    return f"{test.__class__.__module__}.{test.__class__.__qualname__}"


def discover_test_class_counts(tests_dir: Path) -> tuple[dict[str, int], dict[str, str]]:
    """Use unittest discovery, including module-level load_tests hooks."""
    if not tests_dir.is_dir():
        raise ValueError(f"test directory does not exist: {tests_dir}")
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
    class_modules: dict[str, str] = {}
    seen_ids: set[str] = set()
    for test in _iter_tests(suite):
        test_id = test.id()
        if test_id in seen_ids:
            raise RuntimeError(f"duplicate unittest test id: {test_id!r}")
        seen_ids.add(test_id)
        class_id = _test_class_id(test)
        counts[class_id] += 1
        class_modules[class_id] = test.__class__.__module__
    return dict(counts), class_modules


def assign_test_classes_to_shards(
    class_counts: dict[str, int], shard_count: int
) -> list[dict[str, object]]:
    """Balance whole TestCase classes using deterministic LPT assignment."""
    if not class_counts:
        raise ValueError("unittest discovery found no tests")
    if isinstance(shard_count, bool) or not isinstance(shard_count, int):
        raise ValueError("shard count must be an integer")
    if shard_count < 1 or shard_count > len(class_counts):
        raise ValueError(f"shard count must be between 1 and {len(class_counts)}")
    if any(
        not isinstance(name, str) or not name
        or isinstance(count, bool) or not isinstance(count, int) or count < 0
        for name, count in class_counts.items()
    ):
        raise ValueError("test class names and counts must be valid")

    shards: list[dict[str, object]] = [
        {"index": index, "test_count": 0, "test_classes": []}
        for index in range(shard_count)
    ]
    ordered = sorted(class_counts.items(), key=lambda item: (-item[1], item[0]))
    for class_id, test_count in ordered:
        target = min(
            shards,
            key=lambda shard: (int(shard["test_count"]), int(shard["index"])),
        )
        target["test_classes"].append(class_id)
        target["test_count"] = int(target["test_count"]) + test_count
    for shard in shards:
        shard["test_classes"].sort()
    return shards


def build_plan(tests_dir: Path, shard_count: int) -> dict[str, object]:
    class_counts, class_modules = discover_test_class_counts(tests_dir)
    shards = assign_test_classes_to_shards(class_counts, shard_count)
    for shard in shards:
        classes = shard["test_classes"]
        shard["class_test_counts"] = {name: class_counts[name] for name in classes}
        shard["modules"] = sorted({class_modules[name] for name in classes})
    return {
        "schema_version": 2,
        "strategy": "largest-test-class-first; least-loaded-shard; stable-index-tiebreak",
        "total_modules": len(set(class_modules.values())),
        "total_test_classes": len(class_counts),
        "total_tests": sum(class_counts.values()),
        "shards": shards,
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
            f"Discovered {plan['total_tests']} tests in "
            f"{plan['total_test_classes']} test classes across "
            f"{plan['total_modules']} modules; planned {len(plan['shards'])} shards."
        )
        for shard in plan["shards"]:
            print(
                f"shard {shard['index']}: {shard['test_count']} tests, "
                f"{len(shard['test_classes'])} classes, {len(shard['modules'])} modules"
            )
            for class_id in shard["test_classes"]:
                print(f"  {class_id} ({shard['class_test_counts'][class_id]} tests)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
