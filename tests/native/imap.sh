#!/bin/sh
# Loopback TLS fixtures only; no real mailbox, account or elevation.
set -eu
cd "$(dirname "$0")/../.."
cargo test --locked --features imap --test imap
