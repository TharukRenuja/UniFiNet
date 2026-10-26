#!/usr/bin/env python3
"""Read-only Linux proof asset audit. Does not execute the audited ELF or elevate."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def protectedPath(path):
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
    if not stat.S_ISREG(info.st_mode) or info.st_size > 128 * 1024 * 1024:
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("sha256")
    args = parser.parse_args()
    import json
    print(json.dumps(audit(args.binary, args.sha256)))


if __name__ == "__main__":
    main()
