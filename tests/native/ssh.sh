#!/bin/sh
# Disposable loopback SSH server; no real accounts, files, agents or shell execution.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features ssh --test ssh "$@"
