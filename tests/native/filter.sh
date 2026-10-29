#!/bin/sh
# macOS bridge build/tests and SDK probes; no bundle, activation, provider or policy.
set -eu
if [ "$(uname -s)" != Darwin ]; then echo 'Run this SDK gate on macOS.' >&2; exit 2; fi
cd "$(dirname "$0")/../.."
sw_vers
uname -rm
rustc --version --verbose
if command -v git >/dev/null 2>&1 && git rev-parse --git-dir >/dev/null 2>&1; then
    git describe --always --dirty
fi
xcrun --sdk macosx swiftc -typecheck tests/native/filter.swift
xcrun --sdk macosx clang -fsyntax-only -fmodules -Wall -Wextra -Werror -mmacosx-version-min=10.15.4 tests/native/filter.m
xcrun --sdk macosx clang -fsyntax-only -fblocks -fmodules -mmacosx-version-min=10.15 tests/native/packet-abi.m
cargo check --locked --features macosPacket,trafficObserve --lib
cargo test --locked --features macosPacket,trafficObserve --lib --test flows --test packet-quota --test packet-policy --test packet-pacing --test traffic "$@" -- --test-threads=1 --nocapture
cargo run --locked --offline --features macosFilter --example flows
