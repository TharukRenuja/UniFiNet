# Read-only PID inventory. No elevation, images, arguments or network traffic.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Run this gate on Windows.'
}
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features processInfo --test processes processInventoryBounds -- --exact
    if ($LASTEXITCODE -ne 0) { throw 'Process inventory bounds gate failed.' }
    cargo test --locked --features processInfo --test processes nativeProcessInventoryIncludesCaller -- --exact
    if ($LASTEXITCODE -ne 0) { throw 'Native process inventory gate failed.' }
    cargo test --locked --features processSockets --test process-sockets -- --exact nativeProcessSocketEndpointsAndBounds
    if ($LASTEXITCODE -ne 0) { throw 'Native process socket endpoint gate failed.' }
} finally {
    Pop-Location
}
