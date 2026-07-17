<#
.SYNOPSIS
    Starts all Heimdall-CLI services on Windows: Wazuh manager (WSL2),
    PostgreSQL, Ollama, and the terminal agent, in that order.

.DESCRIPTION
    One-shot bootstrap script that starts all Heimdall-CLI services in the
    correct order.

    This script is not a supervisor. It starts the required services,
    validates the environment, optionally ingests pending alerts,
    then launches the interactive agent.

    Wazuh runs in WSL2 via systemd.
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

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host ("==> " + $Message) -ForegroundColor Cyan
}
function Write-Ok {
    param([string]$Message)
    Write-Host ("    [OK]   " + $Message) -ForegroundColor Green
}
function Write-Warn {
    param([string]$Message)
    Write-Host ("    [WARN] " + $Message) -ForegroundColor Yellow
}
function Write-Fail {
    param([string]$Message)
    Write-Host ("    [FAIL] " + $Message) -ForegroundColor Red
}


function Invoke-Wsl {
    param([string]$Command)

    $output = & wsl -d $WslDistro -- bash -c $Command

    if ($LASTEXITCODE -ne 0) {
        throw ("WSL command failed: $Command")
    }

    return (($output | Out-String).Trim())
}

# ------------------------------------------------------------------
# 0. Load .env into this process environment
# ------------------------------------------------------------------
$EnvFile = Join-Path $RootDir ".env"
if (-not (Test-Path $EnvFile)) {
    Write-Fail ".env not found. Copy .env.example to .env and fill it in first."
    exit 1
}

Write-Step "Loading .env"
Get-Content $EnvFile | ForEach-Object {
    $line = $_
    if ($line -match "^\s*#" -or $line -match "^\s*$") { return }
    $parts = $line -split "=", 2
    if ($parts.Length -eq 2) {
        $key = $parts[0].Trim()
        $val = $parts[1].Trim().Trim("`"").Trim("'")
        [System.Environment]::SetEnvironmentVariable($key, $val, "Process")
    }
}
Write-Ok ".env loaded"

$WslDistro  = $env:WSL_DISTRO_NAME
if ([string]::IsNullOrEmpty($WslDistro)) { $WslDistro = "Ubuntu" }

$OllamaHost = $env:OLLAMA_HOST
if ([string]::IsNullOrEmpty($OllamaHost)) { $OllamaHost = "http://localhost:11434" }

# ------------------------------------------------------------------
# 1. Wazuh manager (WSL2)
# ------------------------------------------------------------------
if (-not $SkipWazuh) {
    Write-Step ("Starting Wazuh manager in WSL2 (" + $WslDistro + ")")

    try {
        $status = Invoke-Wsl "systemctl show wazuh-manager --property=ActiveState --value"
    } catch {
        Write-Fail $_.Exception.Message
        exit 1
    }

    if ($status -eq "active") {
        Write-Ok "wazuh-manager already running"
    } else {
        Write-Host "    starting wazuh-manager (you may be prompted for your WSL sudo password)..."
        wsl -d $WslDistro -- sudo systemctl start wazuh-manager

        $maxWaitSeconds = 120
        $pollInterval = 5
        $waited = 0
        $started = $false

        while ($waited -lt $maxWaitSeconds) {

            Start-Sleep -Seconds $pollInterval
            $waited += $pollInterval

            try {
                $status = Invoke-Wsl "systemctl show wazuh-manager --property=ActiveState --value"
            }
            catch {
                Write-Warn "Unable to query Wazuh status yet..."
                continue
            }

            switch ($status) {

                "active" {
                    $started = $true
                    break
                }

                "activating" {
                    Write-Host ("    still starting... (" + $waited + "s / " + $maxWaitSeconds + "s)")
                }

                "failed" {
                    Write-Fail "wazuh-manager failed to start."
                    Write-Fail "Check:"
                    Write-Fail "  wsl -d $WslDistro -- sudo journalctl -xeu wazuh-manager.service --no-pager"
                    exit 1
                }

                default {
                    Write-Host ("    current state: " + $status + " (" + $waited + "s / " + $maxWaitSeconds + "s)")
                }
            }
        }

        if (-not $started) {
            Write-Fail "Timed out waiting for wazuh-manager."
            exit 1
        }

        Write-Ok ("wazuh-manager reached ActiveState=active after " + $waited + "s")
    }

    # --------------------------------------------------------------
    # Wait until the Wazuh API is actually accepting connections.
    # Type=forking means ActiveState=active can happen before
    # wazuh-apid has bound port 55000.
    # --------------------------------------------------------------

    Write-Host "    waiting for Wazuh API..."

    $apiReady = $false
    $apiWaited = 0

    while ($apiWaited -lt 60) {

        Start-Sleep -Seconds 3
        $apiWaited += 3

        $result = wsl -d $WslDistro -- bash -c "curl -sk -o /dev/null -w '%{http_code}' https://localhost:55000 2>/dev/null"

        if (($result | Out-String).Trim() -match "^\d{3}$") {
            $apiReady = $true
            break
        }
    }

    if ($apiReady) {
        Write-Ok ("Wazuh API responding after +" + $apiWaited + "s")
    }
    else {
        Write-Warn "Wazuh API is still not responding."
        Write-Warn "check_env.py may temporarily report Wazuh as unreachable."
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
        Write-Host ("    starting " + $pgService.Name + "...")
        Start-Service $pgService.Name

        $timeout = 30
        while ($timeout -gt 0 -and $pgService.Status -ne "Running") {
            Start-Sleep -Seconds 1
            $timeout--
            $pgService.Refresh()
        }
    }
    if ($pgService.Status -eq "Running") {
        Write-Ok ($pgService.Name + " is running")
    } else {
        Write-Fail ($pgService.Name + " did not start. Check Windows Services (services.msc)")
    }
} else {
    Write-Warn "No PostgreSQL Windows service found (name starting 'postgresql*'). Confirm it is installed as a service."
}

# ------------------------------------------------------------------
# 3. Ollama (native Windows)
# ------------------------------------------------------------------
if (-not $SkipOllama) {
    Write-Step ("Checking Ollama at " + $OllamaHost)
    $ollamaUp = $false
    try {
        $resp = Invoke-WebRequest -Uri ($OllamaHost + "/api/tags") -UseBasicParsing -TimeoutSec 3
        if ($resp.StatusCode -eq 200) { $ollamaUp = $true }
    } catch {
        $ollamaUp = $false
    }

    if ($ollamaUp) {
        Write-Ok ("Ollama already responding at " + $OllamaHost)
    } elseif ($OllamaHost -match "localhost|127\.0\.0\.1") {
        Write-Host "    starting local Ollama..."
        Start-Process "ollama" -ArgumentList "serve" -WindowStyle Hidden

        $timeout = 30
        $started = $false

        while ($timeout -gt 0) {
            try {
                $resp = Invoke-WebRequest -Uri ($OllamaHost + "/api/tags") -UseBasicParsing -TimeoutSec 2
                if ($resp.StatusCode -eq 200) {
                    Write-Ok "Ollama started"
                    $started = $true
                    break
                }
            } catch {}

            Start-Sleep -Seconds 1
            $timeout--
        }

        if (-not $started) {
            Write-Fail "Could not reach Ollama after starting. Is it installed?"
        }
    } else {
        Write-Fail ("Ollama not reachable at " + $OllamaHost + " (remote host). Confirm it is running there.")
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
    Write-Warn "check_env.py reported failures. Review the output above before continuing."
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

    Write-Host ""
    Write-Host "==============================================="
    Write-Host "Supporting services are ready."
    Write-Host "Launching Heimdall-CLI..."
    Write-Host "Press Ctrl+C to exit the agent."
    Write-Host "==============================================="
    Write-Host ""

    python -m agent
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "'python -m agent' exited non-zero, or the module is not implemented yet."
        Write-Warn "All supporting services are up. Run your current entrypoint manually if needed."
    }
} else {
    Write-Ok "All supporting services are up (-SkipAgent set, not launching the agent)"
}