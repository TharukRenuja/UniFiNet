#!/bin/sh
# Read-only configured-service query; no start/stop/settings actions.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS required' >&2; exit 2; }
xcrun clang -std=c11 -Wall -Wextra -Werror -fsyntax-only tests/vpn.c
exec cargo test --locked --features vpnInfo --lib platform::macos::vpn::native::nativeServiceInventory -- --ignored --exact --nocapture
