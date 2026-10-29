#!/bin/sh
# Route/mark checks only in a fresh mapped-user/network namespace.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo' >&2; exit 2; }
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo 'Pass the absolute routes or forwarding test executable' >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
[ -x "$1" ] || exit 2
fixture=${2:-isolatedInterfaceRouteLookup}
case "$fixture" in isolatedInterfaceRouteLookup|isolatedForwarding) ;; *) exit 2;; esac
listing=$("$1" --list --ignored --exact "$fixture")
printf '%s\n' "$listing" | grep -Fxq "$fixture: test" || exit 2
unifinetInterfaceRouteOriginalNet=$(readlink /proc/self/ns/net)
export unifinetInterfaceRouteOriginalNet
export unifinetInterfaceRouteProof=isolated
exec timeout 35s unshare --user --map-root-user --net "$1" "$fixture" --exact --ignored --nocapture
