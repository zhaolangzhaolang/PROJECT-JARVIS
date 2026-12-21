from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "plan_unittest_shards.py"


class UnittestShardPlannerTests(unittest.TestCase):
    def _write(self, root: Path, name: str, content: str) -> None:
        (root / name).write_text(content, encoding="utf-8")

    def _run(
        self, root: Path, *args: str, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        if cwd is None:
            cwd = root.parent / "outside-working-directory"
        cwd.mkdir(parents=True, exist_ok=True)
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--tests-dir", str(root), *args],
            check=False,
            capture_output=True,
            text=True,
            cwd=cwd,
        )

    def test_plan_is_deterministic_and_covers_discovered_tests_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write(
                root,
                "test_alpha.py",
                "import unittest\n"
                "class Alpha(unittest.TestCase):\n"
                " def test_one(self): pass\n"
                " def test_two(self): pass\n",
            )
            self._write(
                root,
                "test_beta.py",
                "import unittest\n"
                "class Beta(unittest.TestCase):\n"
                " def test_hidden(self): pass\n"
                " def test_selected(self): pass\n"
                "def load_tests(loader, tests, pattern):\n"
                " return unittest.TestSuite([Beta('test_selected')])\n",
            )
            self._write(
                root,
                "test_gamma.py",
                "import unittest\n"
                "class Gamma(unittest.TestCase):\n"
                " def test_only(self): pass\n",
            )

            first = self._run(root, "--shards", "2", "--format", "json")
            second = self._run(root, "--shards", "2", "--format", "json")
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(first.stdout, second.stdout)

            plan = json.loads(first.stdout)
            self.assertEqual(plan["total_modules"], 3)
            self.assertEqual(plan["total_tests"], 4)
            self.assertEqual(
                sum(shard["test_count"] for shard in plan["shards"]), 4
            )
            modules = sorted({
                module
                for shard in plan["shards"]
                for module in shard["modules"]
            })
            self.assertEqual(modules, ["test_alpha", "test_beta", "test_gamma"])
            classes = [
                class_id
                for shard in plan["shards"]
                for class_id in shard["test_classes"]
            ]
            self.assertEqual(len(classes), len(set(classes)))
            beta_count = sum(
                shard["class_test_counts"].get("test_beta.Beta", 0)
                for shard in plan["shards"]
            )
            self.assertEqual(beta_count, 1)


    def test_discovers_tests_importing_repo_package_from_external_cwd(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "checkout"
            root = repository / "tests"
            package = repository / "jarvis_core"
            root.mkdir(parents=True)
            package.mkdir()
            (package / "__init__.py").write_text("VALUE = 7\n", encoding="utf-8")
            self._write(
                root,
                "test_import_repo.py",
                "import unittest\n"
                "import jarvis_core\n"
                "class ImportRepo(unittest.TestCase):\n"
                " def test_value(self): self.assertEqual(jarvis_core.VALUE, 7)\n",
            )
            outside_checkout = repository.parent / "outside-working-directory"
            result = self._run(
                root, "--shards", "1", "--format", "json", cwd=outside_checkout
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotEqual(
                outside_checkout.resolve(), repository.resolve()
            )
            self.assertNotIn(
                str(repository.resolve()), str(outside_checkout.resolve())
            )
            plan = json.loads(result.stdout)
            self.assertEqual(plan["total_modules"], 1)
            self.assertEqual(plan["total_tests"], 1)

    def test_one_module_can_be_split_across_test_classes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write(
                root,
                "test_many_classes.py",
                "import unittest\n"
                "class Alpha(unittest.TestCase):\n"
                " def test_one(self): pass\n"
                "class Beta(unittest.TestCase):\n"
                " def test_one(self): pass\n"
                "class Gamma(unittest.TestCase):\n"
                " def test_one(self): pass\n"
                "class Delta(unittest.TestCase):\n"
                " def test_one(self): pass\n",
            )
            result = self._run(root, "--shards", "2", "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            plan = json.loads(result.stdout)
            self.assertEqual(plan["total_modules"], 1)
            self.assertEqual(plan["total_test_classes"], 4)
            self.assertEqual([s["test_count"] for s in plan["shards"]], [2, 2])
            self.assertEqual([len(s["modules"]) for s in plan["shards"]], [1, 1])
            self.assertTrue(all(len(s["test_classes"]) == 2 for s in plan["shards"]))

    def test_rejects_invalid_shard_count(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write(
                root,
                "test_one.py",
                "import unittest\n"
                "class One(unittest.TestCase):\n"
                " def test_one(self): pass\n",
            )
            result = self._run(root, "--shards", "2")
            self.assertEqual(result.returncode, 2)
            self.assertIn("shard count must be between 1 and 1", result.stderr)

    def test_discovery_errors_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write(root, "test_broken.py", "raise RuntimeError('broken import')\n")
            result = self._run(root, "--shards", "1")
            self.assertEqual(result.returncode, 2)
            self.assertIn("unittest discovery reported errors", result.stderr)

    def test_runner_executes_only_its_planned_shard(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "checkout"
            root = repository / "tests"
            root.mkdir(parents=True)
            self._write(
                root,
                "test_alpha.py",
                "import unittest\n"
                "class Alpha(unittest.TestCase):\n"
                " def test_one(self): pass\n"
                " def test_two(self): pass\n",
            )
            self._write(
                root,
                "test_beta.py",
                "import unittest\n"
                "class Beta(unittest.TestCase):\n"
                " def test_three(self): pass\n",
            )
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT.parent / "run_unittest_shard.py"),
                    "--tests-dir", str(root),
                    "--shards", "2",
                    "--shard-index", "0",
                ],
                check=False,
                capture_output=True,
                text=True,
                cwd=repository.parent,
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn("Running shard 1/2:", result.stdout)
            self.assertIn("Ran 2 tests", result.stderr)
            self.assertIn("START test_alpha.Alpha.test_one", result.stderr)
            self.assertIn("END test_alpha.Alpha.test_two", result.stderr)


    def test_runner_reports_slow_tests(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "checkout"
            root = repository / "tests"
            root.mkdir(parents=True)
            self._write(
                root,
                "test_slow.py",
                "import time, unittest\\n"
                "class Slow(unittest.TestCase):\\n"
                " def test_slow(self): time.sleep(0.02)\\n",
            )
            env = os.environ.copy()
            env["JARVIS_SLOW_TEST_SECONDS"] = "0.001"
            env["JARVIS_STACK_DUMP_SECONDS"] = "30"
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT.parent / "run_unittest_shard.py"),
                    "--tests-dir", str(root),
                    "--shards", "1",
                    "--shard-index", "0",
                ],
                check=False,
                capture_output=True,
                text=True,
                cwd=repository.parent,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn("SLOW_TEST test_slow.Slow.test_slow", result.stderr)
            self.assertIn("threshold=0.001s", result.stderr)



    def test_runner_emits_periodic_stack_dump_for_a_stalled_test(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "checkout"
            root = repository / "tests"
            root.mkdir(parents=True)
            self._write(
                root,
                "test_stall.py",
                "import time, unittest\\n"
                "class Stall(unittest.TestCase):\\n"
                " def test_stall(self): time.sleep(0.16)\\n",
            )
            env = os.environ.copy()
            env["JARVIS_SLOW_TEST_SECONDS"] = "10"
            env["JARVIS_STACK_DUMP_SECONDS"] = "0.05"
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT.parent / "run_unittest_shard.py"),
                    "--tests-dir", str(root),
                    "--shards", "1",
                    "--shard-index", "0",
                ],
                check=False,
                capture_output=True,
                text=True,
                cwd=repository.parent,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn("Timeout (0:00:00.050000)!", result.stderr)
            self.assertIn("test_stall", result.stderr)



if __name__ == "__main__":
    unittest.main()
