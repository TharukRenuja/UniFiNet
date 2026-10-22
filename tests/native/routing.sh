#!/bin/sh
# Dedicated interface in a disposable Mac environment only. Read reports/route-control.md.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS is required' >&2; exit 2; }
[ "$#" -ge 5 ] && [ "$#" -le 6 ] && [ "$5" = --allow-change ] || { echo 'Usage: sh tests/native/routing.sh index destination prefix scoped|global --allow-change [nextHop]' >&2; exit 2; }
case "$4" in scoped|global) ;; *) echo 'explicit scoped/global context required' >&2; exit 2;; esac
export unifinetRouteProof=dedicated
export unifinetRouteIndex="$1"
export unifinetRouteDestination="$2"
export unifinetRoutePrefix="$3"
export unifinetRouteScope="$4"
export unifinetRouteNextHop="${6-}"
exec cargo test --locked --features routeControl --test routing nativeMacosRouteRoundtrip -- --exact --ignored --nocapture
