# Read-only observation and callback cleanup; no connect, disconnect or scan request.
param([Parameter(Mandatory=$true)][string]$interfaceGuid)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows required' }
$previousInterface = $env:unifinetWifiInterface
try {
    $env:unifinetWifiInterface = $interfaceGuid
    cargo test --locked --features wifiControl --lib platform::windows::wifi::native::nativeWindowsConnectionCallbackTeardown -- --ignored --exact --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Callback teardown proof failed' }
    cargo test --locked --features wifiControl --lib platform::windows::wifi::native::nativeWindowsConnectionObservation -- --ignored --exact --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Connection observation proof failed' }
} finally {
    $env:unifinetWifiInterface = $previousInterface
}
