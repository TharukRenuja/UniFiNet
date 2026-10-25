# Local explicit/implicit FTPS fixtures; disposable credentials and loopback data listeners; no host files or shell.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features ftps --test ftps @args
    if ($LASTEXITCODE -ne 0) { throw 'FTPS gate failed.' }
} finally { Pop-Location }
