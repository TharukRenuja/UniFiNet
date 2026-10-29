param([switch]$AllowChange)
$ErrorActionPreference = 'Stop'
if (-not $AllowChange) { throw 'Use -AllowChange only as administrator in a disposable Windows VM; read docs/native.md first.' }
$previousProof = $env:unifinetFirewallProof
try {
    $env:unifinetFirewallProof = 'disposableWindows'
    cargo test --locked --features firewall --test firewall windowsNative::temporaryInboundSourcePolicy -- --exact --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Inbound native fixture failed; inspect native cleanup before retrying.' }
} finally {
    if ($null -eq $previousProof) { Remove-Item Env:unifinetFirewallProof -ErrorAction SilentlyContinue }
    else { $env:unifinetFirewallProof = $previousProof }
}
