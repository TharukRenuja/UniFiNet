#!/usr/bin/env python3
"""Plan/build/run named native checks; never implicitly runs privileged proofs."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import re
import uuid
from datetime import datetime, timezone


def cargoChecks(features, tests, library=False):
    command = ["cargo", "test", "--locked"]
    if features:
        command += ["--features", features]
    if library:
        command += ["--lib"]
    for test in tests:
        command += ["--test", test]
    return command


def plan(group, host, build=False, offline=False):
    if host not in ["Linux", "Windows", "Darwin"]:
        raise ValueError("Supported hosts: Linux, Windows, macOS")
    if group == "core":
        commands = [cargoChecks("", [], True), cargoChecks("legacyAccounting", ["resolve"], True)]
    elif group == "system":
        commands = [cargoChecks("routeInfo,neighborInfo,counterInfo,processSockets,tcpInfo,topology,queueInfo,queueControl,systemDns", [
            "routes", "neighbors", "topology", "counters", "processes", "process-sockets", "descriptors", "socket", "tcp-info", "queues"], True)]
    elif group == "protocols":
        commands = [cargoChecks("imap,smtp,mqttTls,framingDuplex,localIpc,transportAsync,diagnosticsAsync,ftps,sftp,websocketAsync,http3", [
            "protocols", "diagnostics", "discovery", "resolve", "asynchronous", "tls", "smtp", "imap", "mqtt", "framing", "framing-duplex", "local", "ssh", "sftp", "ftps", "quic", "http3", "websocket", "wss"])]
    elif group == "policy":
        commands = [cargoChecks("policyStore,policyKeys,policySecret,policyKeychain,packetPacing,actionAuth,hostPolicy", ["authorization", "flows", "sealed", "storage", "recovery", "quota-record", "quota-ledger", "quota-recovery", "packet-quota", "packet-policy", "packet-pacing", "quota-sealed", "quota-storage", "approval", "keys", "secret", "keychain"], True)]
        commands.append(cargoChecks("policySeal,hostPolicy,localIpc,framing", ["local"]))
    elif group == "routing":
        commands = [cargoChecks("routeControl", ["routing", "rule-control", "next-hop-route", "nexthops", "policy"], True)]
    elif group == "diagnostics":
        commands = [cargoChecks("icmp", ["icmp", "diagnostics", "discovery"], True)]
    elif group == "vpn":
        commands = [cargoChecks("vpnControl,macosVpn", [], True)]
    elif group == "windowsPacket":
        commands = [cargoChecks("windowsPacket", ["packet-quota", "quota-ledger"], True)]
    elif group == "macosSdk" and host == "Darwin":
        if build:
            raise ValueError("macosSdk executes SDK/setup fixtures; choose --run explicitly")
        commands = [["sh", "tests/native/filter.sh"], ["sh", "tests/native/xpc.sh"]]
    elif group == "windowsIpc" and host == "Windows":
        commands = [cargoChecks("localIpc", ["local", "local-server"])] if build else [
            cargoChecks("localIpc", ["local"]) + ["windows::nativePipeTokenRestoresThreadAndRefusesExistingIdentity", "--", "--exact"],
            cargoChecks("localIpc", ["local"]) + ["windows::nativePipeOwnerIsCheckedBeforeReturningConnection", "--", "--exact"],
            ["powershell", "-NoProfile", "-NonInteractive", "-File", "tests/native/admission.ps1"]]
    else:
        raise ValueError("The selected group is unavailable on this host")
    for command in commands:
        if command[0] == "cargo" and build:
            command += ["--no-run"]
        if offline and command[0] in ["cargo", "sh"]:
            command += ["--offline"]
        if offline and command[0] == "powershell":
            raise ValueError("windowsIpc script has no offline parameter; pre-cache dependencies first")
    return commands


def requireOrdinaryUser(host):
    if host == "Windows":
        if ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("Use an ordinary, non-elevated development shell")
    elif os.geteuid() == 0:
        raise RuntimeError("Use an ordinary development account without sudo")


def suitePlan(host, build=False, offline=False):
    groups = ["core", "system", "routing", "diagnostics", "protocols", "policy", "vpn", "windowsPacket"]
    if host == "Darwin" and not build:
        groups.append("macosSdk")
    # This script has no offline switch; preserve the existing explicit IPC gate instead.
    if host == "Windows" and not offline:
        groups.append("windowsIpc")
    return [(group, command) for group in groups for command in plan(group, host, build, offline)]


def testCounts(line):
    match = re.search(r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out", line)
    return dict(zip(["passed", "failed", "ignored", "measured", "filtered"], map(int, match.groups()))) if match else None


def runMeasured(command, root):
    executable = shutil.which(command[0])
    if not executable:
        return {"state": "failed", "reason": "missingTool", "tool": command[0], "exitCode": None, "testCounts": None}
    totals = None
    # Stream bounded chunks to the console; never persist raw host/endpoint/error output.
    with subprocess.Popen([executable, *command[1:]], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace") as child:
        try:
            while True:
                line = child.stdout.readline(16384)
                if not line:
                    break
                print(line, end="", flush=True)
                counts = testCounts(line)
                if counts is not None:
                    if totals is None:
                        totals = dict.fromkeys(counts, 0)
                    for key, value in counts.items():
                        totals[key] += value
            code = child.wait()
        except BaseException:
            child.terminate()
            raise
    return {"state": "passed" if code == 0 and (totals is None or totals["failed"] == 0) else "failed", "exitCode": code, "testCounts": totals}


def runSuite(commands, root, host, build, reportPath):
    requireOrdinaryUser(host)
    destination = Path(reportPath) if reportPath else root / "reports" / ("native-" + uuid.uuid4().hex + ".json")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Exclusive creation preserves prior evidence; POSIX mode is not a Windows ACL promise.
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    pending = ["privileged BPF/ETW/capture/driver/firewall/shaping/tunnel tests", "real VPN/Wi-Fi/profile mutations", "signed NetworkExtension/provider/XPC deployment", "native crash supervision, loss, continuity and persistent recovery", "feature-conditional/ignored tests and unselected APIs"]
    if host == "Windows" and not any(group == "windowsIpc" for group, _ in commands):
        pending.append("explicit windowsIpc gate omitted in offline mode")
    report = {"schema": 1, "host": host, "architecture": platform.machine(), "osVersion": platform.version(), "createdUtc": datetime.now(timezone.utc).isoformat(), "action": "build" if build else "run", "state": "running", "coverage": "Selected ordinary checks only; Cargo configuration/runners can override targets. Not exhaustive native or production qualification.", "cargoBuildTarget": os.environ.get("CARGO_BUILD_TARGET"), "toolchain": {"python": platform.python_version(), "rustc": None, "cargo": None}, "commit": None, "dirty": None, "commands": [], "pending": pending}
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        def save():
            output.seek(0)
            json.dump(report, output, indent=2)
            output.write("\n")
            output.truncate()
            output.flush()
            os.fsync(output.fileno())
        try:
            for tool in ["rustc", "cargo"]:
                if shutil.which(tool):
                    try:
                        version = subprocess.run([tool, "--version"], cwd=root, capture_output=True, text=True, timeout=10)
                        if version.returncode == 0:
                            report["toolchain"][tool] = version.stdout.strip()[:4096]
                    except (OSError, subprocess.TimeoutExpired):
                        pass
            if shutil.which("git"):
                head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=10)
                if head.returncode == 0:
                    report["commit"] = head.stdout.strip()
                status = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, timeout=10)
                if status.returncode == 0:
                    report["dirty"] = bool(status.stdout)
            save()
            for group, command in commands:
                row = {"group": group, "command": command, "state": "running"}
                report["commands"].append(row)
                save()
                print(json.dumps({"group": group, "state": "running"}), flush=True)
                try:
                    row.update(runMeasured(command, root))
                    if build and row["state"] == "passed":
                        row["state"] = "built"
                except OSError:
                    row.update({"state": "failed", "reason": "executionError"})
                save()
            report["state"] = "failed" if any(row["state"] == "failed" for row in report["commands"]) else "built" if build else "passed"
        except (KeyboardInterrupt, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            report["state"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
            report["reason"] = type(error).__name__
            if report["commands"] and report["commands"][-1]["state"] == "running":
                report["commands"][-1]["state"] = "unresolved"
        finally:
            save()
    print(json.dumps({"state": report["state"], "report": str(destination), "pending": pending}), flush=True)
    return 0 if report["state"] in ["passed", "built"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", choices=["core", "system", "routing", "diagnostics", "protocols", "policy", "macosSdk", "windowsIpc", "windowsPacket", "vpn"], default=None)
    parser.add_argument("--suite", action="store_true", help="All named ordinary groups for this host; privileged/mutating proofs remain separate")
    parser.add_argument("--report", help="New summary JSON path for --suite --run/--build; defaults to ignored reports/")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--build", action="store_true", help="Compile/link only; not native execution evidence")
    action.add_argument("--run", action="store_true", help="Execute the named ordinary-user check group")
    parser.add_argument("--offline", action="store_true", help="Require cached Cargo dependencies where supported")
    args = parser.parse_args(argv)
    host = platform.system()
    if args.suite and args.group:
        parser.error("Choose --suite or --group")
    if args.report and (not args.suite or not (args.run or args.build)):
        parser.error("--report requires --suite --run or --suite --build")
    if args.suite:
        try:
            commands = suitePlan(host, args.build, args.offline)
            print(json.dumps({"host": host, "suite": True, "action": "build" if args.build else "run" if args.run else "plan", "commands": commands}), flush=True)
            if not args.run and not args.build:
                return 0
            return runSuite(commands, Path(__file__).resolve().parents[2], host, args.build, args.report)
        except (OSError, RuntimeError, ValueError) as error:
            print(json.dumps({"state": "failed", "reason": type(error).__name__}), file=sys.stderr)
            return 1
    args.group = args.group or "core"
    try:
        commands = plan(args.group, host, args.build, args.offline)
    except ValueError as error:
        parser.error(str(error))
    root = Path(__file__).resolve().parents[2]
    print(json.dumps({"host": host, "group": args.group, "action": "build" if args.build else "run" if args.run else "plan", "commands": commands}), flush=True)
    if not args.build and not args.run:
        return 0
    try:
        requireOrdinaryUser(host)
        for command in commands:
            executable = shutil.which(command[0])
            if not executable:
                raise RuntimeError(f"Required tool missing: {command[0]}")
            result = subprocess.run([executable, *command[1:]], cwd=root, check=False)
            if result.returncode != 0:
                print(json.dumps({"state": "failed", "group": args.group, "exitCode": result.returncode}), flush=True)
                return 1
    except (OSError, RuntimeError, KeyboardInterrupt) as error:
        print(json.dumps({"state": "failed", "group": args.group, "error": str(error) or type(error).__name__}), file=sys.stderr)
        return 1
    print(json.dumps({"state": "built" if args.build else "passed", "group": args.group}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
