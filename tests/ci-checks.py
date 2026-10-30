#!/usr/bin/env python3
"""CI planner tests; no native activation or network access."""
import contextlib
import io
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("ciRunner", Path(__file__).with_name("ci.py"))
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


class ciChecks(unittest.TestCase):
    def testNativeTargetsStayExplicitAndMutationFixturesStayExcluded(self):
        for host, target in [("Linux", "x86_64-unknown-linux-gnu"), ("Linux", "aarch64-unknown-linux-gnu"),
                             ("Windows", "x86_64-pc-windows-msvc"), ("Windows", "aarch64-pc-windows-msvc"),
                             ("Darwin", "x86_64-apple-darwin"), ("Darwin", "aarch64-apple-darwin")]:
            plan = ci.ciPlan(host, target)
            groups = [group for group, _ in plan]
            self.assertIn("all-features-build", groups)
            self.assertIn("lint-default", groups)
            self.assertEqual("feature-isolation" in groups, host == "Linux" and target == "x86_64-unknown-linux-gnu")
            self.assertNotIn("windowsIpc", groups)
            self.assertEqual("capture-parser" in groups, host != "Windows")
            for _, command in plan:
                self.assertNotIn("--ignored", command)
                if command[0] == "cargo":
                    self.assertEqual(command[command.index("--target") + 1], target)
                    self.assertIn("--locked", command)
                    self.assertIn("--offline", command)
                elif command[0] == "python":
                    self.assertEqual(command, ["python", "-I", "tests/feature-check.py"])
                else:
                    self.assertIn(command[1], ["tests/native/filter.sh", "tests/native/xpc.sh"])

    def testEarlierFailureRemainsVisibleAfterPassingFinalCommand(self):
        output = io.StringIO()
        report = {"commands": [{"group": "all-features-build", "state": "failed", "exitCode": 101},
                               {"group": "capture-parser", "state": "passed", "exitCode": 0}]}
        with contextlib.redirect_stdout(output):
            ci.printSummary(report)
        self.assertIn("all-features-build: failed (exit 101)", output.getvalue())
        self.assertIn("capture-parser: passed (exit 0)", output.getvalue())

    def testMismatchedHostCannotMasqueradeAsNativeExecution(self):
        result = subprocess.CompletedProcess([], 0, "rustc test\nhost: x86_64-unknown-linux-gnu\n", "")
        with patch.object(ci.subprocess, "run", return_value=result), patch.object(ci.platform, "machine", return_value="x86_64"):
            with self.assertRaises(RuntimeError):
                ci.verifyTarget("aarch64-unknown-linux-gnu")
            self.assertIn("host:", ci.verifyTarget("x86_64-unknown-linux-gnu"))

    def testNativeRustHostAlsoRequiresMatchingMachineArchitecture(self):
        result = subprocess.CompletedProcess([], 0, "host: aarch64-unknown-linux-gnu\n", "")
        with patch.object(ci.subprocess, "run", return_value=result):
            with patch.object(ci.platform, "machine", return_value="AMD64"):
                with self.assertRaises(RuntimeError):
                    ci.verifyTarget("aarch64-unknown-linux-gnu")
            with patch.object(ci.platform, "machine", return_value="ARM64"):
                self.assertIn("aarch64", ci.verifyTarget("aarch64-unknown-linux-gnu"))


if __name__ == "__main__":
    unittest.main()
