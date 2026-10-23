#!/bin/sh
# Public native layout and controlled loopback TCP counters, without elevation.
set -eu
cd "$(dirname "$0")/../.."
case "$(uname -s)" in
    Darwin) cc -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror -fsyntax-only tests/tcp-info.c ;;
    Linux) cc -std=c11 -Wall -Wextra -Werror -fsyntax-only tests/tcp-info.c ;;
    *) echo 'Run on Linux or macOS.' >&2; exit 2 ;;
esac
cargo test --locked --features tcpInfo --test tcp-info
