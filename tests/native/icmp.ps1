param([switch]$AllowLoopbackProbe)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
if (-not $AllowLoopbackProbe) { throw 'Pass -AllowLoopbackProbe for the explicit loopback ICMP fixture.' }
$previousProof = [Environment]::GetEnvironmentVariable('unifinetIcmpProof', 'Process')
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    $env:unifinetIcmpProof = 'loopback'
    cargo test --locked --features icmp --test icmp
    if ($LASTEXITCODE -ne 0) { throw 'ICMP validation gate failed.' }
    cargo test --locked --features icmp --test icmp -- --ignored --exact loopbackEchoAndOwnedCleanup
    if ($LASTEXITCODE -ne 0) { throw 'ICMP native loopback gate failed; inspect native permissions/errors.' }
} finally {
    [Environment]::SetEnvironmentVariable('unifinetIcmpProof', $previousProof, 'Process')
    Pop-Location
}
