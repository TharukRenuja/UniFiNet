#!/bin/sh
# In-memory, local socket and loopback fixtures only; no elevation/configuration changes.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features framingDuplex --test framing --test framing-duplex
