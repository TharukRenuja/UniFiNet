#!/bin/sh
# Local fixtures only; no real accounts, privileged operations or configuration changes.
set -eu
case "$(uname -s)" in Darwin|Linux) ;; *) echo 'Run on Linux or macOS.' >&2; exit 2;; esac
cd "$(dirname "$0")/../.."
cargo test --locked --features imap,smtp,mqttTls,framingDuplex,localIpc,transportAsync,diagnosticsAsync --test diagnostics --test resolve --test asynchronous --test tls --test smtp --test imap --test mqtt --test framing --test framing-duplex --test local "$@"
