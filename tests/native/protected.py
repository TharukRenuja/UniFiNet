#!/usr/bin/env python3
"""Linux proof asset audit and opt-in protected staging. Never executes the target or elevates."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import shutil
import tempfile
import subprocess
import sys


maxAssetBytes = 128 * 1024 * 1024

def protectedPath(path, directory=False):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("An absolute protected path is required")
    # Check lexical parents too: a trusted target reached through a writable alias is unsafe.
    for candidate in [path, *path.parents]:
        info = candidate.lstat()
        if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise ValueError("Asset or parent is not exclusively root-controlled")
    resolved = path.resolve(strict=True)
    for candidate in [resolved, *resolved.parents]:
        info = candidate.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Resolved asset or parent is not exclusively root-controlled")
    info = resolved.stat()
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Expected a protected directory")
    elif not stat.S_ISREG(info.st_mode) or info.st_size > maxAssetBytes:
        raise ValueError("Expected a bounded regular protected file")
    return resolved


def elfReferences(dynamic, headers):
    rejected = ["RPATH", "RUNPATH", "AUDIT", "DEPAUDIT", "FILTER", "AUXILIARY"]
    if any(re.search(r"\(" + tag + r"\)", dynamic) for tag in rejected):
        raise ValueError("ELF search/plugin directives are not allowed in this proof")
    names = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
    if len(names) > 128 or any(not re.fullmatch(r"[A-Za-z0-9_.+-]{1,255}", name) for name in names):
        raise ValueError("Invalid or excessive ELF dependencies")
    if dynamic.count("(NEEDED)") != len(names):
        raise ValueError("Unrecognized ELF dependency syntax")
    loaders = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", headers)
    if len(loaders) > 1 or any(not value.startswith("/") for value in loaders):
        raise ValueError("Invalid ELF interpreter")
    if "INTERP" in headers and not loaders:
        raise ValueError("Unrecognized ELF interpreter syntax")
    return names, loaders


def cacheEntries(text):
    entries = {}
    for line in text.splitlines():
        match = re.fullmatch(r"\s*(\S+)\s+\([^\n]+\)\s+=>\s+(/\S+)\s*", line)
        if match:
            entries.setdefault(match[1], []).append(match[2])
        elif "=>" in line:
            raise ValueError("Unrecognized native loader cache entry")
    return entries


def output(tool, arguments):
    result = subprocess.run([str(tool), *arguments], env={"PATH":"/usr/bin:/usr/sbin", "LC_ALL":"C"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=10, check=True)
    if len(result.stdout) > 8 * 1024 * 1024 or len(result.stderr) > 65536:
        raise ValueError("Native inspection output exceeds evidence bound")
    return result.stdout.decode("utf-8", errors="strict")


def audit(binary, expectedHash):
    if sys.platform != "linux" or not re.fullmatch(r"[0-9a-f]{64}", expectedHash):
        raise ValueError("Linux and an explicit lowercase SHA256 are required")
    binary = protectedPath(binary)
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != expectedHash:
        raise ValueError("Protected executable hash does not match the reviewed build")
    readelf = protectedPath("/usr/bin/readelf")
    ldconfig = protectedPath("/usr/sbin/ldconfig" if Path("/usr/sbin/ldconfig").exists() else "/usr/bin/ldconfig")
    protectedPath("/etc/ld.so.cache")
    if Path("/etc/ld.so.preload").exists():
        preload = protectedPath("/etc/ld.so.preload")
        if preload.read_text().strip():
            raise ValueError("Native loader preloads require a separate reviewed environment")
    cache = cacheEntries(output(ldconfig, ["-p"]))
    pending = [binary]
    visited = set()
    while pending:
        if len(pending) > 1024:
            raise ValueError("Pending dependency graph exceeds proof bound")
        current = protectedPath(pending.pop())
        if current in visited:
            continue
        if len(visited) >= 256:
            raise ValueError("Dependency graph exceeds proof bound")
        visited.add(current)
        names, loaders = elfReferences(output(readelf, ["-dW", str(current)]), output(readelf, ["-lW", str(current)]))
        pending.extend(protectedPath(loader) for loader in loaders)
        for name in names:
            paths = cache.get(name)
            if not paths:
                raise ValueError("A required dependency is absent from the native loader cache")
            # Audit all cache candidates, not a guessed architecture or search-order winner.
            pending.extend(protectedPath(path) for path in paths)
    return {"state":"audited", "sha256":digest, "fileCount":len(visited)}


def openSource(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("An absolute reviewed source path is required")
    descriptor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maxAssetBytes:
            raise ValueError("Source must be a nonempty bounded regular file")
        # Pin before opening for reads, so FIFO/device replacement cannot trigger a privileged open.
        return open("/proc/self/fd/" + str(descriptor), "rb")
    finally:
        os.close(descriptor)


def copyVerified(source, destination, expectedHash):
    digest = hashlib.sha256()
    total = 0
    with destination.open("xb") as target:
        os.chmod(destination, 0o600)
        while True:
            block = source.read(min(65536, maxAssetBytes + 1 - total))
            if not block:
                break
            total += len(block)
            if total > maxAssetBytes:
                raise ValueError("Source grew beyond the asset bound")
            digest.update(block)
            target.write(block)
        if total == 0 or digest.hexdigest() != expectedHash:
            raise ValueError("Copied bytes do not match the reviewed build hash")
        target.flush()
        os.fsync(target.fileno())
        os.fchmod(target.fileno(), 0o500)
        if stat.S_IMODE(os.fstat(target.fileno()).st_mode) != 0o500:
            raise ValueError("Filesystem did not enforce staged executable permissions")


def stage(binary, expectedHash):
    if sys.platform != "linux" or os.geteuid() != 0 or not sys.flags.isolated:
        raise ValueError("Explicit isolated Python under native root is required for staging")
    if not re.fullmatch(r"[0-9a-f]{64}", expectedHash):
        raise ValueError("An explicit reviewed lowercase SHA256 is required")
    protectedPath(Path(__file__).absolute())
    protectedPath(Path(sys.executable).absolute())
    parent = protectedPath("/run", directory=True)
    with openSource(binary) as source:
        folder = Path(tempfile.mkdtemp(prefix="unifinet-proof-", dir=parent))
        try:
            if stat.S_IMODE(folder.stat().st_mode) != 0o700:
                raise ValueError("Filesystem did not enforce private staging directory permissions")
            destination = folder / "traffic"
            copyVerified(source, destination, expectedHash)
            result = audit(destination, expectedHash)
            result.update(state="staged", directory=str(folder), executable=str(destination))
            return result
        except BaseException:
            shutil.rmtree(folder)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", action="store_true", help="Explicit root-only protected staging; never launches the binary")
    parser.add_argument("binary")
    parser.add_argument("sha256")
    args = parser.parse_args()
    import json
    print(json.dumps(stage(args.binary, args.sha256) if args.stage else audit(args.binary, args.sha256)))


if __name__ == "__main__":
    main()
