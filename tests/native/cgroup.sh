#!/bin/sh
# Ordinary user only: isolated network table/loopback changes; existing cgroups are read, never moved/created.
set -eu
[ "$(uname -s)" = Linux ] || { echo 'Linux required' >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo as an ordinary user' >&2; exit 2; }
[ "$#" -eq 1 ] || { echo 'Usage: cgroup.sh /absolute/path/to/firewall-test-executable' >&2; exit 2; }
case "$1" in /*) ;; *) echo 'An explicit absolute test executable path is required' >&2; exit 2;; esac
[ -x "$1" ] || { echo 'Test executable is not executable' >&2; exit 2; }
listing=$("$1" --list --ignored --exact native::isolatedSocketCgroupPolicy)
printf '%s\n' "$listing" | grep -Fxq 'native::isolatedSocketCgroupPolicy: test' || {
    echo 'Required ignored fixture missing: native::isolatedSocketCgroupPolicy' >&2
    exit 2
}
exec unshare --user --map-root-user --net python3 -I - "$1" <<'PY'
import fcntl
import os
import socket
import struct
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as descriptor:
    request = bytearray(40)
    request[:2] = b'lo'
    fcntl.ioctl(descriptor, 0x8913, request, True)  # SIOCGIFFLAGS
    flags = struct.unpack_from('H', request, 16)[0]
    struct.pack_into('H', request, 16, flags | 1)  # IFF_UP, only in the new namespace.
    fcntl.ioctl(descriptor, 0x8914, request, True)  # SIOCSIFFLAGS
os.environ['unifinetFirewallProof'] = 'isolated'
os.execv(sys.argv[1], [sys.argv[1], '--exact', 'native::isolatedSocketCgroupPolicy', '--ignored', '--nocapture'])
PY
