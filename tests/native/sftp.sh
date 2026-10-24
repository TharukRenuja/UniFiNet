#!/bin/sh
# In-memory local SFTP fixture only; no real account, host directory or shell.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features sftp --test ssh --test sftp "$@"
