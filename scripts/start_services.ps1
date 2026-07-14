<#
.SYNOPSIS
    Starts all Heimdall-CLI services on Windows: Wazuh manager (WSL2),
    PostgreSQL, Ollama, and the terminal agent — in that order.

.DESCRIPTION
    Mirrors what scripts/start_services.sh does on native Linux, adapted
    for the Windows split documented in docs/install.md Section 1a:
    Wazuh's manager runs in WSL2 (no native Windows build exists),
    PostgreSQL and Ollama run natively on Windows.

.PARAMETER SkipOllama
    Skip starting local Ollama. Use this if OLLAMA_HOST in .env points at
    a teammate's machine instead of localhost.

.PARAMETER SkipWazuh
    Skip starting the WSL2 Wazuh manager. Use this if it's already running
    or you're managing it separately.

.PARAMETER SkipAgent
    Start all supporting services and validate the environment, but don't
    launch the agent itself at the end. Useful while the agent module is
    still under development.

.EXAMPLE
    .\scripts\start_services.ps1
    .\scripts\start_services.ps1 -SkipOllama
    .\scripts\start_services.ps1 -SkipAgent
#>

param(
    [switch]$SkipOllama,
    [switch]$SkipWazuh,
    [switch]$SkipAgent
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    [OK]   $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "    [WARN] $msg" -ForegroundColor Yellow }
function Write-Fail($msg) { Write-Host "    [FAIL] $msg" -ForegroundColor Red }

# ------------------------------------------------------------------
# 0. Load .env into this process's environment
# ------------------------------------------------------------------
$EnvFile = Join-Path $RootDir ".env"
if (-not (Test-Path $EnvFile)) {
    Write-Fail ".env not found. Copy .env.example to .env and fill it in first."
    exit 1
}

Write-Step "Loading .env"
Get-Content $EnvFile | ForEach-Object {
    if ($_ -match '^\s*#' -or $_ -match '^\s*$') { return }
    $parts = $_ -split '=', 2
    if ($parts.Length -eq 2) {
        $key = $parts[0].Trim()
        $val = $parts[1].Trim().Trim('"').Trim("'")
        [System.Environment]::SetEnvironmentVariable($key, $val, "Process")
    }
}
Write-Ok ".env loaded"

$WslDistro  = if ($env:WSL_DISTRO_NAME) { $env:WSL_DISTRO_NAME } else { "Ubuntu" }
$OllamaHost = if ($env:OLLAMA_HOST)     { $env:OLLAMA_HOST }     else { "http://localhost:11434" }

# ------------------------------------------------------------------
# 1. Wazuh manager (WSL2)
# ------------------------------------------------------------------
if (-not $SkipWazuh) {
    Write-Step "Starting Wazuh manager in WSL2 ($WslDistro)"

    $status = (wsl -d $WslDistro -- bash -c "systemctl is-active wazuh-manager 2>/dev/null").Trim()
    if ($status -eq "active") {
        Write-Ok "wazuh-manager already running"
    } else {
        Write-Host "    starting wazuh-manager (you may be prompted for your WSL sudo password)..."
        wsl -d $WslDistro -- sudo systemctl start wazuh-manager
        Start-Sleep -Seconds 5
        $status = (wsl -d $WslDistro -- bash -c "systemctl is-active wazuh-manager 2>/dev/null").Trim()
        if ($status -eq "active") {
            Write-Ok "wazuh-manager started"
        } else {
            Write-Fail "wazuh-manager did not start — check: wsl -d $WslDistro -- sudo journalctl -u wazuh-manager -xe"
        }
    }

    Write-Step "Refreshing alert file read permissions (does not survive log rotation)"
    wsl -d $WslDistro -- sudo chmod o+rx /var/ossec
    wsl -d $WslDistro -- sudo chmod o+rx /var/ossec/logs
    wsl -d $WslDistro -- sudo chmod o+rx /var/ossec/logs/alerts
    wsl -d $WslDistro -- sudo chmod o+r /var/ossec/logs/alerts/alerts.json
    Write-Ok "permissions refreshed"
} else {
    Write-Warn "Skipping Wazuh startup (-SkipWazuh)"
}

# ------------------------------------------------------------------
# 2. PostgreSQL (native Windows service)
# ------------------------------------------------------------------
Write-Step "Checking PostgreSQL"
$pgService = Get-Service -Name "postgresql*" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($pgService) {
    if ($pgService.Status -ne "Running") {
        Write-Host "    starting $($pgService.Name)..."
        Start-Service $pgService.Name
        Start-Sleep -Seconds 3
        $pgService.Refresh()
    }
    if ($pgService.Status -eq "Running") {
        Write-Ok "$($pgService.Name) is running"
    } else {
        Write-Fail "$($pgService.Name) did not start — check Windows Services (services.msc)"
    }
} else {
    Write-Warn "No PostgreSQL Windows service found (name starting 'postgresql*') — confirm it's installed as a service"
}

# ------------------------------------------------------------------
# 3. Ollama (native Windows)
# ------------------------------------------------------------------
if (-not $SkipOllama) {
    Write-Step "Checking Ollama at $OllamaHost"
    $ollamaUp = $false
    try {
        $resp = Invoke-WebRequest -Uri "$OllamaHost/api/tags" -UseBasicParsing -TimeoutSec 3
        if ($resp.StatusCode -eq 200) { $ollamaUp = $true }
    } catch { $ollamaUp = $false }

    if ($ollamaUp) {
        Write-Ok "Ollama already responding at $OllamaHost"
    } elseif ($OllamaHost -match "localhost|127\.0\.0\.1") {
        Write-Host "    starting local Ollama..."
        Start-Process "ollama" -ArgumentList "serve" -WindowStyle Hidden
        Start-Sleep -Seconds 3
        try {
            $resp = Invoke-WebRequest -Uri "$OllamaHost/api/tags" -UseBasicParsing -TimeoutSec 5
            if ($resp.StatusCode -eq 200) { Write-Ok "Ollama started" } else { Write-Fail "Ollama did not respond after starting" }
        } catch {
            Write-Fail "Could not reach Ollama after starting — is it installed? https://ollama.com"
        }
    } else {
        Write-Fail "Ollama not reachable at $OllamaHost (remote host) — confirm it's running there, e.g. on your teammate's machine"
    }
} else {
    Write-Warn "Skipping Ollama startup (-SkipOllama)"
}

# ------------------------------------------------------------------
# 4. Validate environment
# ------------------------------------------------------------------
Write-Step "Validating environment"
python scripts\check_env.py
if ($LASTEXITCODE -ne 0) {
    Write-Warn "check_env.py reported failures — review above before continuing"
}

# ------------------------------------------------------------------
# 5. Ingest any pending Wazuh alerts
# ------------------------------------------------------------------
if (Test-Path "ingest_alerts.py") {
    Write-Step "Ingesting pending Wazuh alerts"
    python ingest_alerts.py
}

# ------------------------------------------------------------------
# 6. Launch the agent
# ------------------------------------------------------------------
if (-not $SkipAgent) {
    Write-Step "Launching Heimdall-CLI agent"
    python -m agent
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "'python -m agent' exited non-zero or the module isn't implemented yet."
        Write-Warn "All supporting services are up — run your current entrypoint manually if needed."
    }
} else {
    Write-Ok "All supporting services are up (-SkipAgent set, not launching the agent)"
}