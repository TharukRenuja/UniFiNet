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
        commands = [cargoChecks("", [], True)]
    elif group == "system":
        commands = [cargoChecks("routeInfo,neighborInfo,counterInfo,processSockets,tcpInfo,topology", [
            "routes", "neighbors", "topology", "counters", "processes", "process-sockets", "descriptors", "socket", "tcp-info"])]
    elif group == "protocols":
        commands = [cargoChecks("imap,smtp,mqttTls,framingDuplex,localIpc,transportAsync,diagnosticsAsync,ftps,sftp,websocketAsync,http3", [
            "protocols", "diagnostics", "discovery", "resolve", "asynchronous", "tls", "smtp", "imap", "mqtt", "framing", "framing-duplex", "local", "ssh", "sftp", "ftps", "quic", "http3", "websocket", "wss"])]
    elif group == "policy":
        commands = [cargoChecks("policyStore,policyKeys,policySecret,policyKeychain,packetPacing", ["flows", "sealed", "storage", "recovery", "quota-record", "quota-ledger", "quota-recovery", "packet-quota", "packet-policy", "packet-pacing", "quota-sealed", "quota-storage", "approval", "keys", "secret", "keychain"], True)]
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", choices=["core", "system", "protocols", "policy", "macosSdk", "windowsIpc", "windowsPacket", "vpn"], default="core")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--build", action="store_true", help="Compile/link only; not native execution evidence")
    action.add_argument("--run", action="store_true", help="Execute the named ordinary-user check group")
    parser.add_argument("--offline", action="store_true", help="Require cached Cargo dependencies where supported")
    args = parser.parse_args(argv)
    host = platform.system()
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
