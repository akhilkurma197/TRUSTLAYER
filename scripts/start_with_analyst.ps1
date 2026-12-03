# Starts the Trust Layer backend with the website's AI analyst on a local Ollama model. Nothing is downloaded and
# nothing leaves this machine. Environment variables apply to this window only.
#   powershell -ExecutionPolicy Bypass -File scripts\start_with_analyst.ps1 [-Model qwen3.5:4b]
param([string]$Model = 'gemma3:4b')
$ErrorActionPreference = 'Stop'
try { $installed = (Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 10).models.name }
catch { throw 'Ollama is not answering on 127.0.0.1:11434. Start Ollama, or run "npm start" to use Trust Layer without the analyst.' }
if ($installed -notcontains $Model) { throw "The model $Model is not installed. Installed: $($installed -join ', ')" }
$env:TRUSTLAYER_AI_PROVIDER = 'ollama'
$env:TRUSTLAYER_AI_MODEL = $Model
Remove-Item Env:TRUSTLAYER_AI_BASE_URL -ErrorAction SilentlyContinue
Set-Location (Split-Path $PSScriptRoot -Parent)
Write-Host "AI analyst: $Model (local). Answers typically take 20 to 90 seconds on a CPU."
node backend/server.js
