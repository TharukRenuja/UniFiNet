# Requires a Windows SDK Developer PowerShell; read-only query and loopback fixture.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) { throw 'Run in a Windows SDK Developer PowerShell for the native ABI gate.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cl.exe /nologo /std:c11 /W4 /WX /Zs /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=0x0A000003 tests/tcp-info.c
    if ($LASTEXITCODE -ne 0) { throw 'Native TCP_INFO layout gate failed.' }
    cargo test --locked --features tcpInfo --test tcp-info
    if ($LASTEXITCODE -ne 0) { throw 'TCP counter fixture failed; native support/errors require investigation.' }
} finally { Pop-Location }
