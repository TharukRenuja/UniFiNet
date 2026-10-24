# Disposable loopback SSH server; no real accounts, files, agents or shell execution.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features ssh --test ssh @args
    if ($LASTEXITCODE -ne 0) { throw 'Pinned SSH gate failed.' }
} finally { Pop-Location }
