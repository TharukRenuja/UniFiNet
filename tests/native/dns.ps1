# Non-mutating field construction test; no DNS setter is called.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows required' }
cargo test --locked --features dnsControl --lib platform::windows::dnsChanges::checks::selectedFieldsOnly -- --exact --nocapture
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
