# Packs the Chrome extension into trust-layer-chrome-extension-v<version>.zip with one top-level folder,
# the layout the README describes. It copies the extension folder as it is and never touches anything else.
param([string]$Out = (Get-Location).Path)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Get-Content (Join-Path $root 'extension/manifest.json') -Raw | ConvertFrom-Json
$zip = Join-Path $Out "trust-layer-chrome-extension-v$($manifest.version).zip"
$stage = Join-Path ([IO.Path]::GetTempPath()) ("tl-pack-" + [Guid]::NewGuid().ToString('N'))
$dest = Join-Path $stage 'trust-layer-chrome-extension-v1'
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item -Path (Join-Path $root 'extension/*') -Destination $dest -Recurse -Force
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $dest -DestinationPath $zip -CompressionLevel Optimal
Remove-Item $stage -Recurse -Force
Write-Output $zip
