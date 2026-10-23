#!/bin/sh
# Read-only PID inventory; no elevation, images, arguments or network traffic.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run this gate on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features processInfo --test processes processInventoryBounds -- --exact
cargo test --locked --features processInfo --test processes nativeProcessInventoryIncludesCaller -- --exact
cargo test --locked --features processSockets --test process-sockets -- --exact nativeProcessSocketEndpointsAndBounds
