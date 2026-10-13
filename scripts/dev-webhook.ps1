<#
.SYNOPSIS
  Development only: run `autosp serve` and forward GitHub webhooks to it through smee.

.DESCRIPTION
  Reads SMEE_URL from the environment or, if unset, from .env in the repo root (values are never
  printed). Starts the smee client in the background, runs the webhook service in the foreground,
  and stops smee when the service exits (Ctrl+C). Does NOT install anything: if smee is missing it
  tells you the install command and exits.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\dev-webhook.ps1 -Port 8080
#>
param(
    [int]$Port = 8080,
    [string]$WebhookPath = "/github/webhook"
)
$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

function Get-DotEnvValue([string]$Name) {
    $envFile = Join-Path $repoRoot ".env"
    if (-not (Test-Path $envFile)) { return $null }
    foreach ($line in Get-Content $envFile) {
        $t = $line.Trim()
        if ($t -eq "" -or $t.StartsWith("#")) { continue }
        if ($t -match "^(?:export\s+)?$([regex]::Escape($Name))\s*=\s*(.*)$") {
            return $Matches[1].Trim().Trim('"').Trim("'")
        }
    }
    return $null
}

$smeeUrl = $env:SMEE_URL
if (-not $smeeUrl) { $smeeUrl = Get-DotEnvValue "SMEE_URL" }
if (-not $smeeUrl) {
    [Console]::Error.WriteLine("SMEE_URL is not set (environment or .env). Create a channel at https://smee.io.")
    exit 2
}
if ($smeeUrl -notmatch "^https://smee\.io/") {
    [Console]::Error.WriteLine("SMEE_URL must be an https://smee.io/... channel URL.")
    exit 2
}

$smee = Get-Command smee.cmd -ErrorAction SilentlyContinue  # .cmd shim; Start-Process cannot run smee.ps1
if (-not $smee) {
    Write-Host "smee client is not installed. Install it once with:  npm install -g smee-client"
    Write-Host "(not installed automatically)"
    exit 3
}

$target = "http://localhost:$Port$WebhookPath"
Write-Host "Forwarding smee channel -> $target"
$smeeProc = Start-Process -FilePath $smee.Source -ArgumentList @("--url", $smeeUrl, "--target", $target) `
    -NoNewWindow -PassThru
try {
    Push-Location $repoRoot
    uv run python -m autosp serve --port $Port
} finally {
    Pop-Location
    if ($smeeProc -and -not $smeeProc.HasExited) {
        Stop-Process -Id $smeeProc.Id -Force
        Write-Host "smee stopped"
    }
}
