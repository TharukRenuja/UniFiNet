# Loopback TLS fixtures only; no real mailbox, account or elevation.
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features imap --test imap
    if ($LASTEXITCODE -ne 0) { throw 'IMAP gate failed.' }
} finally { Pop-Location }
