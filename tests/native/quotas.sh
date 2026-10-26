#!/bin/sh
# Exact readback fixture; changes are confined to a new user/network namespace.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo' >&2; exit 2; }
[ "$#" -eq 1 ] || { echo 'Pass the absolute quotas test executable built with firewall' >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
listing=$("$1" --list --ignored --exact isolatedQuotaReadback)
printf '%s\n' "$listing" | grep -Fxq 'isolatedQuotaReadback: test' || { echo 'Quota readback fixture missing' >&2; exit 2; }
unifinetQuotaOriginalNet=$(readlink /proc/self/ns/net)
export unifinetQuotaOriginalNet
export unifinetQuotaProof=isolated
exec unshare --user --map-root-user --net "$1" isolatedQuotaReadback --exact --ignored --nocapture
