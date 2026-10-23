# Explicit local socket policy test. No service installation/start/elevation fallback.
param([switch]$AllowLocalFlow)
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT' -or !$AllowLocalFlow) {throw 'Windows and -AllowLocalFlow required'}
cargo test --locked --features queueControl --lib platform::windows::shaping::checks
if ($LASTEXITCODE -ne 0) {exit $LASTEXITCODE}
cargo test --locked --features queueControl --test qos invalidRateAndUnconnectedSocket -- --exact
if ($LASTEXITCODE -ne 0) {exit $LASTEXITCODE}
$env:unifinetQosProof='localFlow'
cargo test --locked --features queueControl --test qos nativeUdpLifecycle -- --exact --ignored --nocapture
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --locked --features queueControl --test qos nativeTcpLifecycle -- --exact --ignored --nocapture
exit $LASTEXITCODE
