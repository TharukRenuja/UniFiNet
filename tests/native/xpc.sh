#!/bin/sh
# Native SDK/parser/setup checks. No Mach service activation, install or network changes.
set -eu
if [ "$(uname -s)" != Darwin ]; then echo 'Run this XPC gate on macOS.' >&2; exit 2; fi
cd "$(dirname "$0")/../.."
sw_vers
uname -rm
rustc --version --verbose
if command -v git >/dev/null 2>&1 && git rev-parse --git-dir >/dev/null 2>&1; then
    git describe --always --dirty
fi
testFolder=$(mktemp -d "${TMPDIR:-/tmp}/unifinet-xpc.XXXXXX")
trap 'rm -f "$testFolder/interface"; rmdir "$testFolder"' 0
xcrun --sdk macosx clang -fobjc-arc -fblocks -Wall -Wextra -Werror -framework Foundation tests/native/xpc.m -o "$testFolder/interface"
"$testFolder/interface"
xcrun --sdk macosx swift tests/native/xpc.swift
cargo test --locked --features macosXpc,macosFilter --lib "$@" -- --test-threads=1 --nocapture
