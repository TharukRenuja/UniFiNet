#!/bin/sh
# Local explicit/implicit FTPS fixtures; disposable credentials and loopback data listeners; no host files or shell.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features ftps --test ftps "$@"
