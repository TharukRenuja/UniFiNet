# Read-only native type inventory; no creation, configuration or deletion.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows required' }
cargo test --locked --features linkInfo --lib platform::windows::kinds::checks::nativeKinds -- --ignored --exact --nocapture
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
