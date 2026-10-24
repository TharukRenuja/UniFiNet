#!/bin/sh
# Pure policy tests/example only; no sockets, service or enforcement installation.
set -eu
cd "$(dirname "$0")/../.."
cargo test --locked --features firewall --test flows "$@"
cargo run --locked --offline --features firewall --example flows
