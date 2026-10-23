# Ordinary-account local SID policy fixture; no elevation or persistent settings.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
$previousSid = $env:UNIFINET_TEST_SID
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    $env:UNIFINET_TEST_SID = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    cargo test --locked --features localIpc --test local-server -- --ignored --exact nativeSidPolicyAndExclusiveLifetime
    if ($LASTEXITCODE -ne 0) { throw 'Windows local SID admission gate failed.' }
} finally {
    $env:UNIFINET_TEST_SID = $previousSid
    Pop-Location
}
