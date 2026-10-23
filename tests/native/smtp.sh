#!/bin/sh
# Loopback TLS/SMTP fixtures only; no real credentials, external mail or elevation.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run this gate on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features smtp --test smtp
