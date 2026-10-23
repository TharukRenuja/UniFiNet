#!/bin/sh
# Explicit loopback ICMP only. Never changes permissions or native configuration.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run on Linux or macOS.' >&2; exit 2;; esac
if [ "${unifinetIcmpProof:-}" != loopback ]; then
    echo 'Set unifinetIcmpProof=loopback to authorize the loopback ICMP fixture.' >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
cargo test --locked --features icmp --test icmp
cargo test --locked --features icmp --test icmp -- --ignored --exact loopbackEchoAndOwnedCleanup
