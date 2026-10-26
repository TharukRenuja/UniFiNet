#!/bin/sh
# Only a fresh user/network namespace is changed; no host firewall or revision store.
set -eu
[ "$(uname -s)" = Linux ] || { echo 'Linux required' >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo as an ordinary user' >&2; exit 2; }
[ "$#" -eq 1 ] || { echo 'Usage: recovery.sh /absolute/path/to/firewall-test-executable' >&2; exit 2; }
case "$1" in /*) ;; *) echo 'An absolute test executable path is required' >&2; exit 2;; esac
[ -x "$1" ] || { echo 'Test executable is not executable' >&2; exit 2; }
listing=$("$1" --list --ignored --exact native::isolatedPolicyRecovery)
printf '%s\n' "$listing" | grep -Fxq 'native::isolatedPolicyRecovery: test' || {
    echo 'Recovery fixture missing; build firewall tests with policyStore' >&2
    exit 2
}
exec unshare --user --map-root-user --net sh -eu -c '
    ip link set lo up
    export unifinetFirewallProof=isolated
    exec "$1" --exact native::isolatedPolicyRecovery --ignored --nocapture
' sh "$1"
