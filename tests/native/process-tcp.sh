#!/bin/sh
# Own-process and test-owned child loopback measurements; no elevation/configuration changes.
set -eu
if [ "$(uname -s)" != Linux ]; then echo 'This native process measurement gate requires Linux.' >&2; exit 2; fi
cd "$(dirname "$0")/../.."
cargo test --locked --features processTcpInfo --test process-tcp -- --exact native::processMeasurementsRetainIdentityAndExcludeOtherProcess
