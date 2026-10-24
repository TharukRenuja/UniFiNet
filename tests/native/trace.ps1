# Build in a Windows SDK Developer PowerShell. Execution requires explicit -run.
param([switch]$run)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Run on Windows.' }
$source = Join-Path $PSScriptRoot 'trace.c'
& (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') /d /c ver
Write-Output ("processBits=" + ([IntPtr]::Size * 8))
Write-Output ("sourceSha256=" + (Get-FileHash -Algorithm SHA256 $source).Hash)
$property = Join-Path $PSScriptRoot '../../native/windows/property.h'
Write-Output ("propertySha256=" + (Get-FileHash -Algorithm SHA256 $property).Hash)
$folder = Join-Path ([IO.Path]::GetTempPath()) ('unifinet-trace-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $folder | Out-Null
try {
    $program = Join-Path $folder 'trace.exe'
    $object = Join-Path $folder 'trace.obj'
    & cl.exe /nologo /W4 /WX /TC $source "/Fo$object" "/Fe$program" /link advapi32.lib ws2_32.lib tdh.lib
    if ($LASTEXITCODE -ne 0) { throw 'ETW proof compilation failed.' }
    Write-Output ("proofSha256=" + (Get-FileHash -Algorithm SHA256 $program).Hash)
    if ($run) {
        & $program --run
        if ($LASTEXITCODE -ne 0) { throw 'ETW lifecycle proof failed; retain native error output.' }
    }
} finally { Remove-Item -Recurse -Force $folder }
