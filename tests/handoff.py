#!/usr/bin/env python3
"""Portable handoff planner checks; no native operations."""
import contextlib
import importlib.util
import io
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
            for group in ["core", "system", "protocols", "policy", "windowsPacket", "vpn"]:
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
        policy = runner.plan("policy", "Linux")[0]
        self.assertIn("policyStore,policyKeys,policySecret,policyKeychain,packetPacing", policy)
        self.assertIn("keychain", policy)
        self.assertIn("topology", runner.plan("system", "Linux")[0])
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
        self.assertEqual(len(runner.plan("macosSdk", "Darwin")), 2)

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
