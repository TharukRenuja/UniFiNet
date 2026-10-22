# Disposable VM/dedicated adapter only; use an unused test address and read reports/address-control.md.
param(
    [Parameter(Mandatory=$true)][UInt64]$InterfaceLuid,
    [Parameter(Mandatory=$true)][string]$Address,
    [Parameter(Mandatory=$true)][ValidateRange(0,128)][int]$PrefixLength,
    [switch]$AllowChange
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required' }
if (-not $AllowChange) { throw 'Explicit -AllowChange required on a dedicated disposable adapter' }
$keys = @('unifinetAddressProof','unifinetAddressLuid','unifinetAddressValue','unifinetAddressPrefix')
$previous = @{}
foreach ($key in $keys) { $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process') }
try {
    $env:unifinetAddressProof = 'dedicated'
    $env:unifinetAddressLuid = $InterfaceLuid.ToString([Globalization.CultureInfo]::InvariantCulture)
    $env:unifinetAddressValue = $Address
    $env:unifinetAddressPrefix = $PrefixLength.ToString([Globalization.CultureInfo]::InvariantCulture)
    cargo test --locked --features addressControl --lib platform::windows::addressChanges::checks::dedicatedAddressRoundtrip -- --exact --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Native address proof failed; inspect state and cleanup evidence manually' }
} finally {
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process') }
}
