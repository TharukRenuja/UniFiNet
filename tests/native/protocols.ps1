# Local fixtures only; no real accounts, privileged operations or configuration changes.
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    cargo test --locked --features imap,smtp,mqttTls,framingDuplex,localIpc,transportAsync,diagnosticsAsync --test diagnostics --test resolve --test asynchronous --test tls --test smtp --test imap --test mqtt --test framing --test framing-duplex --test local @args
    if ($LASTEXITCODE -ne 0) { throw 'Local protocol integration gate failed.' }
} finally { Pop-Location }
