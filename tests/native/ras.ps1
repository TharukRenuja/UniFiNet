# Read-only current RAS inventory; never dial, hang up or close enumerated connections.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows required' }
cargo test --locked --features vpnInfo --lib platform::windows::vpn::checks::nativeRasInventory -- --ignored --exact --nocapture
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
