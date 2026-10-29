#!/bin/sh
# Only a fresh mapped-user/network namespace; never modifies host queues.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo' >&2; exit 2; }
[ "$#" = 1 ] || { echo 'Pass the absolute shaping test executable' >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
[ -x "$1" ] || exit 2
listing=$("$1" --list --ignored --exact isolatedShaping)
printf '%s\n' "$listing" | grep -Fxq 'isolatedShaping: test' || exit 2
unifinetShapingOriginalNet=$(readlink /proc/self/ns/net)
export unifinetShapingOriginalNet
export unifinetShapingProof=isolated
exec timeout 30s unshare --user --map-root-user --net "$1" isolatedShaping --exact --ignored --nocapture
