# Non-mutating native row/initializer check. Does not create an address or require elevation.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required' }
cargo test --locked --features addressControl --lib platform::windows::addressChanges::checks::nativeFieldsAndScopedAddress -- --exact --nocapture
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
