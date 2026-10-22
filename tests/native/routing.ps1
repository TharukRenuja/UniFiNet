# Disposable Windows VM/dedicated adapter only. Never use a production/default route.
param(
    [Parameter(Mandatory=$true)][UInt64]$InterfaceLuid,
    [string]$Destination = '198.51.100.0',
    [ValidateRange(0,128)][int]$PrefixLength = 24,
    [string]$NextHop = '',
    [switch]$AllowChange
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $env:OS -ne 'Windows_NT') { throw 'Windows is required' }
if (-not $AllowChange) { throw 'Read reports/route-control.md; pass -AllowChange only in a disposable VM' }
$keys = @('unifinetRouteProof','unifinetRouteLuid','unifinetRouteDestination','unifinetRoutePrefix','unifinetRouteNextHop')
$previous = @{}
foreach ($key in $keys) { $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process') }
try {
    $env:unifinetRouteProof = 'dedicated'
    $env:unifinetRouteLuid = $InterfaceLuid.ToString([Globalization.CultureInfo]::InvariantCulture)
    $env:unifinetRouteDestination = $Destination
    $env:unifinetRoutePrefix = $PrefixLength.ToString([Globalization.CultureInfo]::InvariantCulture)
    $env:unifinetRouteNextHop = $NextHop
    cargo test --locked --features routeControl --test routing nativeWindowsRouteRoundtrip -- --exact --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Native route proof failed; inspect route state and cleanup details manually' }
} finally {
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process') }
}
