#!/bin/sh
# Explicit temporary privileged device creation; read reports/tunnels.md first.
set -eu
[ "$(uname -s)" = Darwin ] || exit 2
[ "$#" -eq 2 ] && [ "$2" = --allow-create ] || { echo 'Usage: sh tests/native/utun.sh unused-utunN --allow-create' >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo 'Requires an explicitly privileged test shell' >&2; exit 2; }
xcrun clang -fsyntax-only tests/utun.c
export unifinetTunnelProof=temporary
export unifinetTunnelName="$1"
exec cargo test --locked --features tunnel --test utun nativeLifecycle -- --exact --ignored --nocapture
