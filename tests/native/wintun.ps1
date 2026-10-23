# Explicit native driver/name changes. Trusted local DLL required; no download or elevation.
param([Parameter(Mandatory=$true)][string]$Dll,[Parameter(Mandatory=$true)][string]$Name,[switch]$AllowDriverChanges)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or !$AllowDriverChanges) { throw 'Windows and -AllowDriverChanges required; read reports/tunnels.md' }
# Rust validates the absolute path before loading any code.
if (!(Test-Path -LiteralPath $Dll -PathType Leaf)) { throw 'Trusted DLL file missing' }
$env:unifinetWintunProof = 'allowDriverChanges'
$env:unifinetWintunDll = $Dll
$env:unifinetWintunName = $Name
cargo test --locked --features tunnel --lib platform::windows::tunnels::checks::ownedTeardownAndRelease -- --exact
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --locked --features tunnel --test wintun nativeSession -- --exact --ignored --nocapture
exit $LASTEXITCODE
