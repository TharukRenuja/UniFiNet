#!/bin/sh
# Fresh mapped-user/network namespace only; never changes host routes or next-hop objects.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo' >&2; exit 2; }
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo 'Pass the absolute next-hop-route test executable built with routeControl' >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
[ -x "$1" ] || exit 2
fixture=${2:-isolatedNextHopRouteControl}
case "$fixture" in isolatedNextHopRouteControl|isolatedNextHopGroupControl|isolatedResilientNextHopGroupControl) ;; *) exit 2;; esac
listing=$("$1" --list --ignored --exact "$fixture")
printf '%s\n' "$listing" | grep -Fxq "$fixture: test" || exit 2
unifinetNextHopOriginalNet=$(readlink /proc/self/ns/net)
export unifinetNextHopOriginalNet
export unifinetNextHopProof=isolated
exec unshare --user --map-root-user --net "$1" "$fixture" --exact --ignored --nocapture
