# Pure policy tests/example only; no sockets, service or enforcement installation.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features firewall --test flows @args
    if ($LASTEXITCODE -ne 0) { throw 'Shared flow policy tests failed.' }
    cargo run --locked --offline --features firewall --example flows
    if ($LASTEXITCODE -ne 0) { throw 'Shared flow policy example failed.' }
} finally { Pop-Location }
