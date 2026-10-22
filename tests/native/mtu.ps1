# Run only against a dedicated disposable virtual adapter in an isolated test machine.
param(
    [Parameter(Mandatory=$true)][UInt64]$InterfaceLuid,
    [ValidateSet('ipv4','ipv6')][string]$Family = 'ipv4',
    [Parameter(Mandatory=$true)][UInt32]$Mtu,
    [switch]$AllowChange
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $env:OS -ne 'Windows_NT') { throw 'Windows is required' }
if (-not $AllowChange) { throw 'Read reports/mtu.md and pass -AllowChange for a dedicated virtual adapter' }
$keys = @('unifinetMtuProof','unifinetMtuLuid','unifinetMtuFamily','unifinetMtuBytes')
$previous = @{}
foreach ($key in $keys) { $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process') }
try {
    $env:unifinetMtuProof = 'dedicated'
    $env:unifinetMtuLuid = $InterfaceLuid.ToString([Globalization.CultureInfo]::InvariantCulture)
    $env:unifinetMtuFamily = $Family
    $env:unifinetMtuBytes = $Mtu.ToString([Globalization.CultureInfo]::InvariantCulture)
    cargo test --locked --features interfaceControl --test mtu nativeMtuRoundtrip -- --exact --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Native MTU proof failed; check restoration and native error details' }
} finally {
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process') }
}
