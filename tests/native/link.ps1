# Dedicated disposable virtual adapter only; down/up can remove routes/addresses.
param([Parameter(Mandatory=$true)][UInt32]$InterfaceIndex, [switch]$AllowChange)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $env:OS -ne 'Windows_NT') { throw 'Windows is required' }
if (-not $AllowChange) { throw 'Read reports/link-control.md and pass -AllowChange for a dedicated virtual adapter' }
$keys = @('unifinetLinkProof','unifinetLinkIndex')
$previous = @{}
foreach ($key in $keys) { $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process') }
try {
    $env:unifinetLinkProof = 'dedicated'
    $env:unifinetLinkIndex = $InterfaceIndex.ToString([Globalization.CultureInfo]::InvariantCulture)
    cargo test --locked --features interfaceControl --test link nativeAdminRoundtrip -- --exact --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Native interface-state proof failed; check restoration and native errors' }
} finally {
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process') }
}
