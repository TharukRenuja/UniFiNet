#!/bin/sh
# Run from the crate root on macOS, only for a dedicated virtual test interface.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS is required' >&2; exit 2; }
[ "$#" -eq 3 ] && [ "$3" = --allow-change ] || { echo 'Usage: sh tests/native/mtu.sh interface mtu --allow-change; read reports/mtu.md first' >&2; exit 2; }
export unifinetMtuProof=dedicated
export unifinetMtuInterface="$1"
export unifinetMtuBytes="$2"
exec cargo test --locked --features interfaceControl --test mtu nativeMtuRoundtrip -- --exact --ignored --nocapture
