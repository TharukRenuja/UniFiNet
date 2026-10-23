#!/bin/sh
# Ordinary-user native UID admission fixture; private temporary socket, no elevation.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features localIpc --test local -- --exact unix::nativeUidAdmissionRejectsAndListenerRemainsReusable
