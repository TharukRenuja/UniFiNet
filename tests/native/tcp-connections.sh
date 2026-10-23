#!/bin/sh
# Current-namespace read-only TCP table measurements plus controlled loopback traffic.
set -eu
if [ "$(uname -s)" != Linux ]; then echo 'This native table gate requires Linux.' >&2; exit 2; fi
cd "$(dirname "$0")/../.."
cargo test --locked --features tcpConnections --test tcp-connections
