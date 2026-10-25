#!/usr/bin/env python3
"""Opt-in macOS signed IPC proof; synthetic records and temporary user jobs only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import tempfile
import time
import uuid


def executableFrom(output):
    candidates = set()
    for line in output.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        if (entry.get("reason") == "compiler-artifact" and entry.get("profile", {}).get("test")
                and entry.get("target", {}).get("name") == "unifinet" and entry.get("executable")):
            candidates.add(entry["executable"])
    if len(candidates) != 1:
        raise RuntimeError("Expected exactly one library-test executable")
    return Path(candidates.pop())


def isMissingJob(result, label):
    names = re.findall(r'Could not find service "([^"]+)"', result.stderr)
    return result.returncode != 0 and names == [label]


def checkResults(mode, server, client):
    if server.get("state") != "passed" or client != {"state": "passed", "mode": mode}:
        raise RuntimeError("Fixture did not pass")
    if server.get("mode") != mode or server.get("rustStateReleased") is not True:
        raise RuntimeError("Server ownership proof missing")
    remaining = server.get("remainingReports")
    allowed = (0,) if mode == "allowed" else (0, 1) if mode == "wrongServer" else (1,)
    if type(remaining) is not int or remaining not in allowed:
        raise RuntimeError("Unexpected source consumption")


def processGone(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def run(arguments, *, timeout=20, env=None, log=None, check=True):
    result = subprocess.run([str(value) for value in arguments], capture_output=True,
                            text=True, timeout=timeout, env=env)
    if log:
        log.write_text(result.stdout + result.stderr)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {Path(arguments[0]).name}; inspect private logs")
    return result


def waitJson(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return json.loads(path.read_text())
        time.sleep(0.05)
    raise RuntimeError(f"Fixture deadline: {path.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", required=True, help="Apple-issued signing identity in your keychain")
    parser.add_argument("--team", required=True, help="Ten-character Apple Team ID")
    args = parser.parse_args()
    if platform.system() != "Darwin" or int(platform.mac_ver()[0].split(".")[0] or "0") < 13:
        parser.error("Requires macOS13+; this runner is not executed on other platforms")
    if os.geteuid() == 0 or not re.fullmatch(r"[A-Z0-9]{10}", args.team) or not args.identity or args.identity.startswith("-"):
        parser.error("Use an ordinary GUI account and an Apple-issued identity/team; no sudo/ad-hoc signing")
    os.umask(0o077)
    os.environ["LC_ALL"] = "C"
    root = Path(__file__).resolve().parents[2]
    os.chdir(root)
    domain = f"gui/{os.geteuid()}"
    run(["/bin/launchctl", "print", domain])  # Check the GUI domain; never save its inventory.
    evidence = root / "reports" / "xpc" / uuid.uuid4().hex
    evidence.mkdir(mode=0o700, parents=True)
    assets = Path(tempfile.mkdtemp(prefix="unifinet-xpc-"))
    active = {}
    summary = {"state": "failed", "osVersion": platform.mac_ver()[0], "cases": []}
    environment = dict(os.environ)
    rolePrefix = "platform::macos::xpc::server::signed::"

    def inspect(label):
        return run(["/bin/launchctl", "print", f"{domain}/{label}"], check=False)

    def cleanup(label, folder, pids):
        (folder / "stop").touch(mode=0o600)
        before = inspect(label)
        pids.update(int(value) for value in re.findall(r"(?m)^\s*pid = (\d+)\s*$", before.stdout))
        run(["/bin/launchctl", "bootout", f"{domain}/{label}"], check=False)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if isMissingJob(inspect(label), label) and pids and all(processGone(pid) for pid in pids):
                return True
            time.sleep(0.1)
        return False

    try:
        for verb in ["bootstrap", "bootout", "print"]:
            run(["/bin/launchctl", "help", verb], check=False, log=evidence / f"launchctl-{verb}.log")
        run(["/usr/bin/codesign", "--help"], check=False, log=evidence / "codesign-help.log")
        build = run(["cargo", "test", "--locked", "--lib", "--features", "macosXpc,macosFilter,trafficObserve",
                     "--no-run", "--message-format=json"], timeout=1200, log=evidence / "build.log")
        original = executableFrom(build.stdout)
        listing = run([original, "--list", "--ignored"]).stdout
        for role in ["signedServerRole", "signedClientRole"]:
            if rolePrefix + role + ": test" not in listing.splitlines():
                raise RuntimeError("Expected signed fixture role missing from executable")
        binaries = {}
        for name, identifier in [("server", "org.unifinet.proof.server"), ("client", "org.unifinet.proof.client"), ("wrong", "org.unifinet.proof.wrong")]:
            executable = assets / name
            shutil.copyfile(original, executable)
            executable.chmod(0o700)
            run(["/usr/bin/codesign", "--force", "--sign", args.identity, "--identifier", identifier,
                 "--options", "runtime", "--timestamp=none", executable], log=evidence / f"{name}-sign.log")
            run(["/usr/bin/codesign", "--verify", "--strict", executable])
            display = run(["/usr/bin/codesign", "--display", "--verbose=4", executable])
            metadata = display.stdout + display.stderr
            if not re.search(r"(?m)^TeamIdentifier=" + re.escape(args.team) + r"$", metadata) or not re.search(r"(?m)^Identifier=" + re.escape(identifier) + r"$", metadata):
                raise RuntimeError("The signed executable's identity/team does not match")
            binaries[name] = executable
        summary["sourceRevision"] = run(["git", "rev-parse", "HEAD"]).stdout.strip()
        summary["sourceDirty"] = bool(run(["git", "status", "--porcelain"]).stdout.strip())
        summary["architecture"] = platform.machine()
        summary["sdkVersion"] = run(["/usr/bin/xcrun", "--show-sdk-version"]).stdout.strip()
        digest = hashlib.sha256()
        with original.open("rb") as inputFile:
            for chunk in iter(lambda: inputFile.read(1024 * 1024), b""):
                digest.update(chunk)
        summary["originalExecutableHash"] = digest.hexdigest()
        for mode in ["allowed", "ungranted", "wrongClient", "wrongServer"]:
            folder = assets / mode
            folder.mkdir(mode=0o700)
            label = "org.unifinet.proof.p" + uuid.uuid4().hex
            if not isMissingJob(inspect(label), label):
                raise RuntimeError("Cannot prove the fresh test job is absent")
            env = {**environment, "unifinetXpcFolder": str(folder), "unifinetXpcService": label,
                   "unifinetXpcTeam": args.team, "unifinetXpcMode": mode}
            job = {"Label": label, "ProgramArguments": [str(binaries["server"]), "--ignored", "--exact", rolePrefix + "signedServerRole", "--nocapture", "--test-threads=1"],
                   "MachServices": {label: True}, "RunAtLoad": True, "KeepAlive": False, "ExitTimeOut": 5,
                   "EnvironmentVariables": {key: value for key, value in env.items() if key.startswith("unifinetXpc") or key == "LC_ALL"},
                   "StandardOutPath": str(folder / "stdout.log"), "StandardErrorPath": str(folder / "stderr.log")}
            plist = folder / "job.plist"
            plist.write_bytes(plistlib.dumps(job))
            pids = set()
            active[label] = (folder, pids)
            run(["/bin/launchctl", "bootstrap", domain, plist])
            pid = waitJson(folder / "ready.json", 15).get("processId")
            if type(pid) is not int or pid <= 1:
                raise RuntimeError("Invalid fixture process identity")
            pids.add(pid)
            for stage in ["baseline", "probe", "control"]:
                if mode == "ungranted" and stage in ["probe", "control"]:
                    marker, reply, revision = ("revoke", "revoked.json", 2) if stage == "probe" else ("restore", "restored.json", 3)
                    (folder / marker).touch(mode=0o600)
                    if waitJson(folder / reply, 3) != {"revision": revision}:
                        raise RuntimeError("Grant transition was not acknowledged")
                clientMode = mode if stage == "probe" else "allowed"
                client = binaries["wrong" if clientMode == "wrongClient" else "client"]
                clientEnv = {**env, "unifinetXpcMode": clientMode, "unifinetXpcStage": stage,
                             "unifinetXpcRestored": "1" if mode == "ungranted" and stage == "control" else "0"}
                run([client, "--ignored", "--exact", rolePrefix + "signedClientRole", "--nocapture", "--test-threads=1"], timeout=15, env=clientEnv, log=evidence / f"{mode}-{stage}.log")
                resultName = "client.json" if stage == "probe" else f"{stage}.json"
                if waitJson(folder / resultName, 1) != {"state": "passed", "mode": clientMode}:
                    raise RuntimeError("Client probe or same-service availability control failed")
            (folder / "stop").touch(mode=0o600)
            serverResult = waitJson(folder / "server.json", 6)
            clientResult = waitJson(folder / "client.json", 1)
            checkResults(mode, serverResult, clientResult)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                status = inspect(label)
                if status.returncode == 0 and processGone(pid) and not re.search(r"(?m)^\s*pid = \d+\s*$", status.stdout) and re.search(r"(?m)^\s*last exit code = 0\s*$", status.stdout):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Server did not exit successfully before bootout")
            if not cleanup(label, folder, pids):
                raise RuntimeError("Native job/process cleanup unverified")
            del active[label]
            summary["cases"].append({"mode": mode, "state": "passed", "remainingReports": serverResult["remainingReports"], "jobRemoved": True, "processExited": True, "rustStateReleased": True})
        summary["state"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        summary["error"] = str(error) or type(error).__name__
    finally:
        for label, (folder, pids) in list(active.items()):
            try:
                if cleanup(label, folder, pids):
                    del active[label]
            except Exception:
                pass  # Unknown cleanup keeps assets and makes the run fail.
        for folder in assets.iterdir():
            if folder.is_dir():
                for filename in ["stdout.log", "stderr.log", "server.json", "client.json", "baseline.json", "control.json", "revoked.json", "restored.json"]:
                    if (folder / filename).is_file():
                        shutil.copyfile(folder / filename, evidence / f"{folder.name}-{filename}")
        if active:
            summary["state"] = "failed"
            summary["retainedAssets"] = str(assets)
            summary["unverifiedJobs"] = list(active)
        else:
            shutil.rmtree(assets)
        (evidence / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({"state": summary["state"], "evidenceFolder": str(evidence)}))
    return 0 if summary["state"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
