#!/usr/bin/env bash
# Cross-platform (macOS / Linux / WSL / Git Bash) offline launcher.
# Supports user-managed PostgreSQL via AI_INV_DATABASE_URL or AI_INV_PGDATA.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DB_NAME="${AI_INV_DB_NAME:-ai_investigation}"

# 1. Python 3 + local virtualenv (no network access is ever performed)
PY=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1; then
    PY="$cand"
    break
  fi
done
if [ -z "$PY" ]; then
  echo "Python 3 is required but was not found on PATH." >&2
  exit 1
fi

VENV="$ROOT/backend/.venv"
if [ ! -x "$VENV/bin/python" ] && [ ! -x "$VENV/Scripts/python.exe" ]; then
  echo "Creating Python virtualenv at $VENV..."
  "$PY" -m venv "$VENV"
fi
if [ -x "$VENV/bin/python" ]; then
  PYTHON="$VENV/bin/python"
else
  PYTHON="$VENV/Scripts/python.exe"
fi

if ! "$PYTHON" -c 'import fastapi, uvicorn, psycopg, cryptography, fitz, fpdf, openpyxl, PIL, yaml, httpx, bcrypt, docx' >/dev/null 2>&1; then
  echo "Missing Python dependencies. Install offline from a wheelhouse:" >&2
  echo "  $PYTHON -m pip install --no-index --find-links <wheelhouse> -r \"$ROOT/backend/requirements.txt\"" >&2
  exit 1
fi

# 2. PostgreSQL (loopback/local only)
READY=(pg_isready -q)
if [ -n "${AI_INV_DATABASE_URL:-}" ]; then
  READY+=("$AI_INV_DATABASE_URL")
fi

if ! "${READY[@]}" 2>/dev/null; then
  echo "Starting local PostgreSQL..."
  case "$(uname -s)" in
    Darwin)
      if command -v brew >/dev/null 2>&1; then
        for formula in $(brew list --formula 2>/dev/null | grep '^postgresql@' | sort -V | tail -1); do
          brew services start "$formula" >/dev/null 2>&1 || true
        done
      fi
      ;;
    Linux)
      if command -v pg_ctlcluster >/dev/null 2>&1; then
        for cluster in $(pg_lsclusters -h 2>/dev/null | awk '$1 ~ /^[0-9]+$/ {print $1" "$2}'); do
          sudo -n pg_ctlcluster $cluster start >/dev/null 2>&1 || true
        done
      fi
      if ! "${READY[@]}" 2>/dev/null && command -v systemctl >/dev/null 2>&1; then
        systemctl --user start postgresql >/dev/null 2>&1 || sudo -n systemctl start postgresql >/dev/null 2>&1 || true
      fi
      ;;
  esac
  if ! "${READY[@]}" 2>/dev/null && [ -n "${AI_INV_PGDATA:-}" ] && command -v pg_ctl >/dev/null 2>&1; then
    pg_ctl -D "$AI_INV_PGDATA" -l "$AI_INV_PGDATA/server.log" start >/dev/null
  fi
fi

if ! "${READY[@]}" 2>/dev/null; then
  echo "PostgreSQL is not reachable. Start it manually or set AI_INV_DATABASE_URL / AI_INV_PGDATA." >&2
  exit 1
fi

if [ -z "${AI_INV_DATABASE_URL:-}" ] && command -v psql >/dev/null 2>&1; then
  if ! psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='${DB_NAME}'" 2>/dev/null | grep -q 1; then
    echo "Creating database ${DB_NAME}..."
    createdb "$DB_NAME"
  fi
fi

# 3. Local loopback LLM runtime (Ollama or llama-server), strictly no egress
if [ -z "${AI_INV_LLM_URL:-}" ]; then
  if command -v ollama >/dev/null 2>&1 && ! curl -sf --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    echo "Starting local Ollama runtime..."
    if [ "$(uname -s)" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
      brew services start ollama >/dev/null 2>&1 || true
    elif command -v systemctl >/dev/null 2>&1; then
      systemctl --user start ollama >/dev/null 2>&1 || true
    else
      ollama serve >/dev/null 2>&1 &
    fi
    sleep 2
  fi
  if curl -sf --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    export AI_INV_LLM_URL="http://127.0.0.1:11434"
    export AI_INV_LLM_MODEL="${AI_INV_LLM_MODEL:-qwen3:8b}"
    # Pre-warm the model to avoid a cold-start timeout on the first chat turn.
    curl -sf --max-time 15 http://127.0.0.1:11434/api/generate \
      -H 'Content-Type: application/json' \
      -d "{\"model\":\"${AI_INV_LLM_MODEL}\",\"keep_alive\":\"${AI_INV_LLM_KEEP_ALIVE:-30m}\",\"prompt\":\"\"}" \
      >/dev/null 2>&1 || true
  elif curl -sf --max-time 2 http://127.0.0.1:8080/v1/models >/dev/null 2>&1; then
    export AI_INV_LLM_URL="http://127.0.0.1:8080"
  fi
fi
export AI_INV_LLM_TIMEOUT="${AI_INV_LLM_TIMEOUT:-180}"

cd "$ROOT/backend"

# 4. Migrate any legacy plaintext audit signing key into the encrypted keystore
"$PYTHON" -m app.keystore migrate

PORT="${AI_INV_PORT:-8765}"
echo "Starting AI Investigation Chat & CoWork System on http://127.0.0.1:${PORT} (LLM: ${AI_INV_LLM_MODEL:-none})..."
echo "Press Ctrl+C to stop."
exec "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
