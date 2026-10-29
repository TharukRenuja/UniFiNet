#!/bin/sh
# Exact readback fixture; changes are confined to a new user/network namespace.
set -eu
[ "$(uname -s)" = Linux ] || exit 2
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo' >&2; exit 2; }
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo 'Pass the absolute quotas test executable built with firewall' >&2; exit 2; }
case "$1" in /*) ;; *) exit 2;; esac
fixture=${2:-isolatedQuotaReadback}
case "$fixture" in isolatedQuotaReadback|isolatedReservationCommit) ;; *) exit 2;; esac
listing=$("$1" --list --ignored --exact "$fixture")
printf '%s\n' "$listing" | grep -Fxq "$fixture: test" || { echo 'Quota readback fixture missing' >&2; exit 2; }
unifinetQuotaOriginalNet=$(readlink /proc/self/ns/net)
export unifinetQuotaOriginalNet
export unifinetQuotaProof=isolated
exec timeout 45s unshare --user --map-root-user --net "$1" "$fixture" --exact --ignored --nocapture
