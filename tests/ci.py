#!/usr/bin/env python3
"""Hosted-runner verification; never substitutes for ordinary-user/native deployment qualification."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("nativeRunner", Path(__file__).parent / "native" / "verify.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def ciPlan(host, target):
    commands = [("lint-default", ["cargo", "clippy", "--locked", "--offline", "--no-default-features", "--all-targets", "--", "-D", "warnings"]),
                ("all-features-build", ["cargo", "check", "--locked", "--offline", "--all-features", "--all-targets"])]
    commands += runner.suitePlan(host, offline=True)
    if host != "Windows":
        commands.append(("capture-parser", runner.cargoChecks("capture,packetInfo", ["capture"], True) + ["--offline"]))
    if host == "Linux" and target == "x86_64-unknown-linux-gnu":
        commands.append(("feature-isolation", ["python", "-I", "tests/feature-check.py"]))
    for _, command in commands:
        if "--ignored" in command:
            raise ValueError("Hosted CI cannot select ignored native mutation fixtures")
        if command[0] == "cargo":
            command[2:2] = ["--target", target]
        elif command not in [["sh", "tests/native/filter.sh", "--offline"], ["sh", "tests/native/xpc.sh", "--offline"],
                             ["python", "-I", "tests/feature-check.py"]]:
            raise ValueError("Unreviewed hosted SDK script")
    return commands


def verifyTarget(target):
    result = subprocess.run(["rustc", "-vV"], check=True, text=True, capture_output=True)
    host = next((line[6:] for line in result.stdout.splitlines() if line.startswith("host: ")), None)
    if host != target:
        raise RuntimeError("Native Rust host does not match the selected matrix target")
    nativeMachine = platform.machine().lower()
    expectedMachines = {"aarch64", "arm64"} if target.startswith("aarch64-") else {"x86_64", "amd64"}
    if nativeMachine not in expectedMachines:
        raise RuntimeError("Python machine architecture does not match the selected native target")
    return result.stdout.strip()


def printSummary(report):
    print("\nVerification summary:", flush=True)
    for row in report["commands"]:
        print(f"  {row['group']}: {row['state']} (exit {row.get('exitCode', 'unknown')})", flush=True)
    if "reason" in report:
        print(f"  Runner error: {report['reason']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--report", default="reports/ci-report.json")
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    host = platform.system()
    commands = ciPlan(host, args.target)
    if args.plan:
        print(json.dumps(commands, indent=2))
        return 0
    root = Path(__file__).resolve().parent.parent
    report = {"schema": 1, "state": "running", "host": host, "architecture": platform.machine(), "osVersion": platform.version(), "target": args.target,
              "executionContext": "CI process privileges; not ordinary-user qualification",
              "coverage": "All-feature compile, selected runtime groups, and isolated Cargo feature library builds on x86_64 Linux; not complete native qualification",
              "pending": ["privileged/native mutation and driver tests", "signed provider deployment", "Windows capture SDK/runtime", "ordinary-user Windows IPC admission", "ignored tests and unselected API paths (feature-isolation covers x86_64 Linux library builds only)", "all-feature Clippy and repository formatting baseline"], "commands": []}
    path = Path(args.report)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        def save():
            output.seek(0)
            json.dump(report, output, indent=2)
            output.write("\n")
            output.truncate()
            output.flush()
            os.fsync(output.fileno())
        try:
            save()
            report["rustc"] = verifyTarget(args.target)
            report["commit"] = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=True, text=True, capture_output=True).stdout.strip()
            os.environ["CARGO_BUILD_TARGET"] = args.target
            for group, command in commands:
                row = {"group": group, "command": command, "state": "running"}
                report["commands"].append(row)
                save()
                row.update(runner.runMeasured(command, root))
                save()
            report["state"] = "failed" if any(row["state"] != "passed" for row in report["commands"]) else "passed"
        except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
            report["state"] = "failed"
            report["reason"] = type(error).__name__
        finally:
            save()
            printSummary(report)
    return 0 if report["state"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
