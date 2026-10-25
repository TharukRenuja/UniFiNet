#!/usr/bin/env python3
"""Portable checks for signed native runner bookkeeping; no native operations."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("signedRunner", Path(__file__).parent / "native" / "signed.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class signedRunnerChecks(unittest.TestCase):
    def testExactAbsenceDoesNotAcceptPermissionOrDomainErrors(self):
        label = "org.unifinet.proof.fixture"
        self.assertTrue(runner.isMissingJob(subprocess.CompletedProcess([], 113, "", f'Could not find service "{label}" in domain for user gui: 501'), label))
        for code, message in [(0, f'Could not find service "{label}"'), (1, "Operation not permitted"), (1, "Could not find domain"), (113, f'Could not find service "{label}other"')]:
            self.assertFalse(runner.isMissingJob(subprocess.CompletedProcess([], code, "", message), label))

    def testArtifactSelectionRejectsMissingAndAmbiguousExecutables(self):
        row = '{"reason":"compiler-artifact","target":{"name":"unifinet"},"profile":{"test":true},"executable":"/tmp/test-one"}'
        self.assertEqual(runner.executableFrom("[]\nnot-json\n" + row), Path("/tmp/test-one"))
        for output in ["", row + "\n" + row.replace("test-one", "test-two")]:
            with self.assertRaises(RuntimeError):
                runner.executableFrom(output)

    def testResultChecksRequireDenialToPreserveSourceAndTrueOwnershipEvidence(self):
        for mode in ["allowed", "ungranted", "wrongClient", "wrongServer"]:
            server = {"state": "passed", "mode": mode, "remainingReports": 0 if mode == "allowed" else 1, "rustStateReleased": True}
            client = {"state": "passed", "mode": mode}
            runner.checkResults(mode, server, client)
            for changed in [{**server, "rustStateReleased": False}, {**server, "remainingReports": True}, {**server, "state": "failed"}]:
                with self.assertRaises(RuntimeError):
                    runner.checkResults(mode, changed, client)
        with self.assertRaises(RuntimeError):
            runner.checkResults("wrongClient", {"state": "passed", "mode": "wrongClient", "remainingReports": 0, "rustStateReleased": True}, {"state": "passed", "mode": "wrongClient"})


if __name__ == "__main__":
    unittest.main()
