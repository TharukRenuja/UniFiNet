#!/usr/bin/env python3
"""Portable handoff planner checks; no native operations."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import os
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("nativeRunner", Path(__file__).parent / "native" / "verify.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class handoffChecks(unittest.TestCase):
    def testPlansUseExistingTestsAndKeepBuildSeparateFromExecution(self):
        root = Path(__file__).resolve().parent.parent
        for host in ["Linux", "Windows", "Darwin"]:
            for group in ["core", "system", "routing", "diagnostics", "protocols", "policy", "windowsPacket", "vpn"]:
                for build in [False, True]:
                    commands = runner.plan(group, host, build, True)
                    for command in commands:
                        self.assertEqual(command[:3], ["cargo", "test", "--locked"])
                        self.assertEqual("--no-run" in command, build)
                        self.assertIn("--offline", command)
                        self.assertNotIn("--ignored", command)
                        for index, word in enumerate(command):
                            if word == "--test":
                                self.assertTrue((root / "tests" / (command[index + 1] + ".rs")).is_file())
        self.assertIn("legacyAccounting", runner.plan("core", "Linux")[1])
        policy = runner.plan("policy", "Linux")[0]
        self.assertIn("policyStore,policyKeys,policySecret,policyKeychain,packetPacing,actionAuth,hostPolicy", policy)
        self.assertIn("policySeal,hostPolicy,localIpc,framing", runner.plan("policy", "Linux")[1])
        self.assertIn("local", runner.plan("policy", "Linux")[1])
        self.assertIn("keychain", policy)
        self.assertIn("topology", runner.plan("system", "Linux")[0])
        system = runner.plan("system", "Linux")[0]
        self.assertIn("queues", system)
        self.assertIn("--lib", system)
        self.assertIn("systemDns", system[system.index("--features") + 1])
        self.assertIn("secret", policy)
        self.assertIn("keys", policy)
        self.assertIn("storage", policy)
        self.assertIn("recovery", policy)
        self.assertIn("quota-record", policy)
        self.assertIn("packet-quota", policy)
        self.assertIn("packet-policy", policy)
        self.assertIn("packet-pacing", policy)
        self.assertIn("quota-sealed", policy)
        self.assertIn("quota-storage", policy)
        self.assertIn("approval", policy)
        self.assertIn("discovery", runner.plan("protocols", "Linux")[0])
        self.assertIn("sealed", policy)
        self.assertIn("--no-run", runner.plan("windowsIpc", "Windows", True)[0])
        self.assertEqual(runner.plan("windowsIpc", "Windows")[-1][-1], "tests/native/admission.ps1")
        self.assertIn("windows::nativePipeTokenRestoresThreadAndRefusesExistingIdentity", runner.plan("windowsIpc", "Windows")[0])
        self.assertIn("windows::nativePipeOwnerIsCheckedBeforeReturningConnection", runner.plan("windowsIpc", "Windows")[1])
        self.assertEqual(len(runner.plan("macosSdk", "Darwin")), 2)

    def testSuiteKeepsPlatformAndPrivilegedGatesSeparate(self):
        for host in ["Linux", "Windows", "Darwin"]:
            for build in [False, True]:
                commands = runner.suitePlan(host, build, False)
                self.assertIn("system", [group for group, _ in commands])
                self.assertIn("routing", [group for group, _ in commands])
                self.assertIn("diagnostics", [group for group, _ in commands])
                for group, command in commands:
                    self.assertNotIn("--ignored", command)
                    self.assertNotIn("--include-ignored", command)
                    self.assertNotIn("sudo", command)
                    if command[0] == "sh":
                        self.assertEqual(host, "Darwin")
                        self.assertEqual(group, "macosSdk")
                        self.assertFalse(build)
                self.assertEqual("windowsIpc" in [group for group, _ in commands], host == "Windows")
            self.assertNotIn("windowsIpc", [group for group, _ in runner.suitePlan(host, False, True)])

    def testSummaryPreservesFailuresUnknownCountsAndPriorEvidence(self):
        self.assertEqual(runner.testCounts("test result: ok. 3 passed; 0 failed; 2 ignored; 0 measured; 1 filtered out"),
            {"passed": 3, "failed": 0, "ignored": 2, "measured": 0, "filtered": 1})
        self.assertIsNone(runner.testCounts("compiled successfully"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "result.json"
            commands = [("core", ["cargo", "test"]), ("system", ["cargo", "test"])]
            with contextlib.redirect_stdout(io.StringIO()), patch.object(runner, "requireOrdinaryUser"), patch.object(runner.shutil, "which", return_value=None), patch.object(runner, "runMeasured", side_effect=[
                {"state": "passed", "exitCode": 0, "testCounts": None},
                {"state": "failed", "exitCode": 7, "testCounts": None}]):
                self.assertEqual(runner.runSuite(commands, root, "Linux", False, report), 1)
            saved = json.loads(report.read_text())
            self.assertEqual(saved["state"], "failed")
            self.assertEqual(len(saved["commands"]), 2)
            self.assertIsNone(saved["commands"][0]["testCounts"])
            self.assertTrue(saved["pending"])
            original = report.read_bytes()
            with patch.object(runner, "requireOrdinaryUser"), self.assertRaises(FileExistsError):
                runner.runSuite(commands, root, "Linux", False, report)
            self.assertEqual(report.read_bytes(), original)
            with contextlib.redirect_stdout(io.StringIO()), patch.object(runner, "requireOrdinaryUser"), patch.object(runner.shutil, "which", return_value=None), patch.object(runner, "runMeasured", return_value={"state": "passed", "exitCode": 0, "testCounts": None}):
                self.assertEqual(runner.runSuite(commands[:1], root, "Linux", True, root / "build.json"), 0)
            built = json.loads((root / "build.json").read_text())
            self.assertEqual(built["state"], "built")
            self.assertEqual(built["commands"][0]["state"], "built")

    def testMeasuredChildRetainsExitAndCountsWithoutPersistingOutput(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = runner.runMeasured([sys.executable, "-c", "print('test result: FAILED. 2 passed; 1 failed; 3 ignored; 0 measured; 4 filtered out'); raise SystemExit(7)"], Path(__file__).parent)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["exitCode"], 7)
        self.assertEqual(result["testCounts"]["failed"], 1)
        self.assertNotIn("stdout", result)
        self.assertNotIn("stderr", result)
        with contextlib.redirect_stdout(io.StringIO()):
            result = runner.runMeasured([sys.executable, "-c", "print('test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out')"], Path(__file__).parent)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["exitCode"], 0)

    def testSuiteRecordsToolchainAndInterruptedWorkWithoutClaimingCleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commands = [("core", ["cargo", "test"])]
            versions = [subprocess.CompletedProcess([], 0, stdout="rustc fixture\n"), subprocess.CompletedProcess([], 0, stdout="cargo fixture\n"), subprocess.CompletedProcess([], 0, stdout="abc123\n"), subprocess.CompletedProcess([], 0, stdout=b"")]
            with contextlib.redirect_stdout(io.StringIO()), patch.object(runner, "requireOrdinaryUser"), patch.object(runner.shutil, "which", return_value="tool"), patch.object(runner.subprocess, "run", side_effect=versions), patch.object(runner, "runMeasured", side_effect=KeyboardInterrupt):
                self.assertEqual(runner.runSuite(commands, root, "Linux", False, root / "interrupted.json"), 1)
            saved = json.loads((root / "interrupted.json").read_text())
            self.assertEqual(saved["toolchain"]["rustc"], "rustc fixture")
            self.assertEqual(saved["toolchain"]["cargo"], "cargo fixture")
            self.assertEqual(saved["commit"], "abc123")
            self.assertFalse(saved["dirty"])
            self.assertEqual(saved["state"], "interrupted")
            self.assertEqual(saved["commands"][0]["state"], "unresolved")

    def testSuitePlanDoesNotRunOrWriteEvidence(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(runner.platform, "system", return_value="Linux"), patch.object(runner, "runSuite") as execute:
            self.assertEqual(runner.main(["--suite"]), 0)
            execute.assert_not_called()

    def testVpnGroupIncludesPersonalVpnModelsWithoutNativeActions(self):
        for host in ["Linux", "Windows", "Darwin"]:
            command = runner.plan("vpn", host, False, True)[0]
            self.assertIn("vpnControl,macosVpn", command)
            self.assertIn("--lib", command)
            for flag in ["--test", "--example", "--ignored", "--include-ignored"]:
                self.assertNotIn(flag, command)

    def testPacketGroupNeverSelectsDriverExecution(self):
        for host in ["Linux", "Windows", "Darwin"]:
            for build in [False, True]:
                commands = runner.plan("windowsPacket", host, build, True)
                self.assertEqual(len(commands), 1)
                command = commands[0]
                self.assertIn("windowsPacket", command)
                self.assertIn("--lib", command)
                self.assertNotIn("--ignored", command)
                self.assertNotIn("--include-ignored", command)
                self.assertNotIn("--example", command)
                self.assertEqual("--no-run" in command, build)

    def testUnavailableOrAmbiguousActionsFailBeforeExecution(self):
        for group, host, build, offline in [("core", "Other", False, False), ("windowsIpc", "Linux", False, False), ("macosSdk", "Windows", False, False), ("macosSdk", "Darwin", True, False), ("windowsIpc", "Windows", False, True), ("unknown", "Linux", False, False)]:
            with self.assertRaises(ValueError):
                runner.plan(group, host, build, offline)

    def testDefaultOnlyPrintsPlanAndFailedChildCannotPass(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(runner.platform, "system", return_value="Linux"), patch.object(runner, "requireOrdinaryUser") as admission, patch.object(runner.subprocess, "run") as child:
            self.assertEqual(runner.main([]), 0)
            admission.assert_not_called()
            child.assert_not_called()
            with patch.object(runner.shutil, "which", return_value="/tool/cargo"):
                child.return_value = subprocess.CompletedProcess([], 7)
                self.assertEqual(runner.main(["--group", "core", "--run"]), 1)
                admission.assert_called_once_with("Linux")
                self.assertFalse(child.call_args.kwargs.get("shell", False))
                child.return_value = subprocess.CompletedProcess([], 0)
                self.assertEqual(runner.main(["--group", "core", "--build"]), 0)
                self.assertIn("--no-run", child.call_args.args[0])

    def testEveryNativeEntryPointHasAnEffectInventory(self):
        root = Path(__file__).resolve().parent.parent
        inventory = (root / "docs" / "native.md").read_text()
        for path in (root / "tests" / "native").iterdir():
            if path.suffix in [".sh", ".ps1", ".py"]:
                self.assertIn("`" + path.name + "`", inventory)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() != 0, "ordinary Linux shell required")
    def testRecoveryRunnerRejectsAbsentFixtureBeforeIsolation(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "empty-tests"
            binary.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" > \"" + str(Path(directory) / "arguments") + "\"\nprintf '0 tests, 0 benchmarks\\n'\n")
            binary.chmod(0o700)
            result = subprocess.run(["sh", str(root / "tests/native/recovery.sh"), str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Recovery fixture missing", result.stderr)
            self.assertIn("--list --ignored --exact native::isolatedPolicyRecovery", (Path(directory) / "arguments").read_text())

    def testElevatedUnixExecutionIsRefused(self):
        with patch.object(runner.os, "geteuid", return_value=0, create=True):
            with self.assertRaises(RuntimeError):
                runner.requireOrdinaryUser("Darwin")


if __name__ == "__main__":
    unittest.main()
