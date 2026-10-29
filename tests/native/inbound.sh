#!/bin/sh
# Fresh mapped-user/network namespace; never installs host firewall rules.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo' >&2; exit 2; }
[ "$#" -eq 1 ] || exit 2
case "$1" in /*) ;; *) exit 2;; esac
[ -x "$1" ] || exit 2
listing=$("$1" --list --ignored --exact native::isolatedInboundSourcePolicy)
printf '%s\n' "$listing" | grep -Fxq 'native::isolatedInboundSourcePolicy: test' || exit 2
unifinetInboundOriginalNet=$(readlink /proc/self/ns/net)
export unifinetInboundOriginalNet
export unifinetFirewallProof=isolated
exec timeout 35s unshare --user --map-root-user --net "$1" native::isolatedInboundSourcePolicy --exact --ignored --nocapture
