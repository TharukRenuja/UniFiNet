#!/bin/sh
# Dedicated disposable macOS interface only; read reports/address-control.md.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS required' >&2; exit 2; }
[ "$#" -eq 4 ] && [ "$4" = --allow-change ] || { echo 'Usage: sh tests/native/address-change.sh interface address prefix --allow-change' >&2; exit 2; }
export unifinetAddressProof=dedicated
export unifinetAddressInterface="$1"
export unifinetAddressValue="$2"
export unifinetAddressPrefix="$3"
exec cargo test --locked --features addressControl --test address dedicatedMacAddressRoundtrip -- --exact --ignored --nocapture
