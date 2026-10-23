# Explicit privileged temporary filter, current executable and one ephemeral loopback port only.
param([switch]$AllowLocalFilter)
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT' -or !$AllowLocalFilter) {throw 'Windows and -AllowLocalFilter required'}
cargo test --locked --features firewall --lib platform::windows::application::checks
if ($LASTEXITCODE -ne 0) {exit $LASTEXITCODE}
cargo test --locked --features firewall --lib platform::windows::firewall::applicationChecks
if ($LASTEXITCODE -ne 0) {exit $LASTEXITCODE}
$env:unifinetApplicationProof='localFilter'
cargo test --locked --features firewall --test application nativeApplicationFilter -- --exact --ignored --nocapture
exit $LASTEXITCODE
