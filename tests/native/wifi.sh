#!/bin/sh
# Non-mutating exact-selection tests only; no RF scan or association is invoked.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'macOS required' >&2; exit 2; }
exec cargo test --locked --features wifiControl --lib platform::macos::wifi::associationChecks::refusesAmbiguityAndNeverMatchesMissingIdentity -- --exact --nocapture
