# In-memory, local named-pipe and loopback fixtures only; no elevation/configuration changes.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features framing --test framing
    if ($LASTEXITCODE -ne 0) { throw 'Framing gate failed.' }
} finally { Pop-Location }
