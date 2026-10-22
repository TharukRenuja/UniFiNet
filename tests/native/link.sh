#!/bin/sh
# Dedicated disposable virtual interface only, at crate root on macOS.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS is required' >&2; exit 2; }
[ "$#" -eq 2 ] && [ "$2" = --allow-change ] || { echo 'Usage: sh tests/native/link.sh interface --allow-change; read reports/link-control.md first' >&2; exit 2; }
export unifinetLinkProof=dedicated
export unifinetLinkInterface="$1"
exec cargo test --locked --features interfaceControl --test link nativeAdminRoundtrip -- --exact --ignored --nocapture
