# Native Windows offline launcher (PowerShell 5.1+)
# Requires local PostgreSQL 16+ and optionally Ollama / llama-server on loopback.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Backend = Join-Path $Root "backend"
$Venv = Join-Path $Backend ".venv"
$PyExe = Join-Path $Venv "Scripts\python.exe"

$PyLauncher = Get-Command py -ErrorAction SilentlyContinue
$PyFallback = Get-Command python -ErrorAction SilentlyContinue
if (-not $PyLauncher -and -not $PyFallback) {
    throw "Python 3 is required but was not found on PATH."
}

if (-not (Test-Path $PyExe)) {
    Write-Host "Creating Python virtualenv at $Venv..."
    if ($PyLauncher) { & py -3 -m venv $Venv } else { & python -m venv $Venv }
}
if (-not (Test-Path $PyExe)) { throw "Failed to create virtualenv at $Venv" }

$check = & $PyExe -c 'import fastapi, uvicorn, psycopg, cryptography, fitz, fpdf, openpyxl, PIL, yaml, httpx, bcrypt, docx' 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Missing Python dependencies. Install offline from a wheelhouse: $PyExe -m pip install --no-index --find-links <wheelhouse> -r $Backend\requirements.txt"
}

if (-not $env:AI_INV_DATABASE_URL) {
    $pg = Get-Command pg_isready -ErrorAction SilentlyContinue
    if ($pg) {
        & pg_isready -q 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Starting local PostgreSQL service..."
            try { Start-Service postgresql-* -ErrorAction Stop } catch {
                Write-Warning "Could not start PostgreSQL service automatically; start it manually."
            }
        }
    }
    $psql = Get-Command psql -ErrorAction SilentlyContinue
    if ($psql) {
        $dbName = if ($env:AI_INV_DB_NAME) { $env:AI_INV_DB_NAME } else { "ai_investigation" }
        $exists = & psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$dbName'" 2>$null
        if ($exists -ne "1") {
            Write-Host "Creating database $dbName..."
            & createdb $dbName
        }
    }
}

if (-not $env:AI_INV_LLM_URL) {
    $ollama = Get-Command ollama -ErrorAction SilentlyContinue
    if ($ollama) {
        try {
            $null = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2
        } catch {
            Write-Host "Starting local Ollama runtime..."
            Start-Process -FilePath $ollama.Source -ArgumentList "serve" -WindowStyle Hidden
            Start-Sleep -Seconds 2
        }
        try {
            $null = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2
            $env:AI_INV_LLM_URL = "http://127.0.0.1:11434"
            if (-not $env:AI_INV_LLM_MODEL) { $env:AI_INV_LLM_MODEL = "qwen3:8b" }
        } catch {}
    }
}
if (-not $env:AI_INV_LLM_TIMEOUT) { $env:AI_INV_LLM_TIMEOUT = "180" }

Push-Location $Backend
try {
    & $PyExe -m app.keystore migrate
    $Port = if ($env:AI_INV_PORT) { $env:AI_INV_PORT } else { "8765" }
    Write-Host "Starting AI Investigation Chat & CoWork System on http://127.0.0.1:$Port ..."
    & $PyExe -m uvicorn app.main:app --host 127.0.0.1 --port $Port
} finally {
    Pop-Location
}
