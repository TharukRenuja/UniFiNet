# Loopback TLS/SMTP fixtures only; no real credentials, external mail or elevation.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run this gate on Windows.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features smtp --test smtp
    if ($LASTEXITCODE -ne 0) { throw 'SMTP fixture gate failed.' }
} finally { Pop-Location }
