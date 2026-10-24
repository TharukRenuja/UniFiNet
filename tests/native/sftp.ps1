# In-memory local SFTP fixture only; no real account, host directory or shell.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features sftp --test ssh --test sftp @args
    if ($LASTEXITCODE -ne 0) { throw 'SFTP gate failed.' }
} finally { Pop-Location }
