#!/bin/sh
# Compile-only macOS NetworkExtension SDK probe; no bundle, activation, provider or policy.
set -eu
if [ "$(uname -s)" != Darwin ]; then echo 'Run this SDK gate on macOS.' >&2; exit 2; fi
cd "$(dirname "$0")/../.."
xcrun --sdk macosx swiftc -typecheck tests/native/filter.swift
