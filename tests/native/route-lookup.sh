#!/bin/sh
# Route/mark checks only in a fresh mapped-user/network namespace.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo' >&2; exit 2; }
[ "$#" = 1 ] || { echo 'Pass the absolute routes test executable' >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
[ -x "$1" ] || exit 2
listing=$("$1" --list --ignored --exact isolatedInterfaceRouteLookup)
printf '%s\n' "$listing" | grep -Fxq 'isolatedInterfaceRouteLookup: test' || exit 2
unifinetInterfaceRouteOriginalNet=$(readlink /proc/self/ns/net)
export unifinetInterfaceRouteOriginalNet
export unifinetInterfaceRouteProof=isolated
exec timeout 35s unshare --user --map-root-user --net "$1" isolatedInterfaceRouteLookup --exact --ignored --nocapture
