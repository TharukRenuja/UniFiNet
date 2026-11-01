#!/bin/sh
# Operates only in a new mapped-user/network namespace.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || exit 2
[ "$#" = 1 ] || exit 2
case "$1" in /*) ;; *) exit 2;; esac
[ -x "$1" ] || exit 2
"$1" --list --ignored --exact isolatedPriorityQueue | grep -Fxq 'isolatedPriorityQueue: test'
unifinetPriorityOriginalNet=$(readlink /proc/self/ns/net)
export unifinetPriorityOriginalNet
export unifinetPriorityProof=isolated
exec timeout 20s unshare --user --map-root-user --net "$1" isolatedPriorityQueue --exact --ignored --nocapture
