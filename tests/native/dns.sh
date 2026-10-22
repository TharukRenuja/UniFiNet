#!/bin/sh
# Non-mutating CoreFoundation dictionary merge test; no preferences session is opened.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS required' >&2; exit 2; }
exec cargo test --locked --features dnsControl --lib platform::macos::dnsChanges::checks::mergePreservesUnknownSettingsAndOriginal -- --exact --nocapture
