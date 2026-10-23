#!/bin/sh
# Read-only native type inventory and SDK scalar-width checks.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS required' >&2; exit 2; }
xcrun clang -std=c11 -Wall -Wextra -Werror -fsyntax-only tests/kinds.c
exec cargo test --locked --features linkInfo --lib platform::macos::kinds::checks::nativeKinds -- --ignored --exact --nocapture
