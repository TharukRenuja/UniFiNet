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
xcrun --sdk macosx swift tests/native/xpc.swift
cargo test --locked --features macosXpc,macosFilter --lib "$@"
