#!/bin/sh
# Run only the already built exact test binary in a fresh user/network namespace.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$#" -eq 1 ] || { echo 'Pass the absolute tunnels test executable from cargo test --no-run --message-format=json' >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
[ -c /dev/net/tun ] || { echo '/dev/net/tun unavailable; native proof not run' >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo 'Run as an ordinary user' >&2; exit 2; }
listing=$("$1" --list --ignored --exact isolatedLifecycle)
printf '%s\n' "$listing" | grep -Fxq 'isolatedLifecycle: test' || {
    echo 'Required ignored fixture missing: isolatedLifecycle' >&2
    exit 2
}
export unifinetTunnelProof=isolated
unifinetTunnelOriginalNet=$(readlink /proc/self/ns/net)
export unifinetTunnelOriginalNet
exec unshare --user --map-root-user --net "$1" isolatedLifecycle --exact --ignored --nocapture
