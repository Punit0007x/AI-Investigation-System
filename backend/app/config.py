from __future__ import annotations

import os
import secrets
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_ROOT = Path(os.getenv("AI_INV_DATA_ROOT", PROJECT_ROOT / "data")).resolve()
OUTPUTS_DIR = (DATA_ROOT / "outputs").resolve()
TEMPLATES_DIR = (DATA_ROOT / "templates").resolve()
LOGS_DIR = (DATA_ROOT / "logs").resolve()
SCHEMA_SQL_PATH = PROJECT_ROOT / "docs" / "database" / "schema.sql"
FRONTEND_DIR = PROJECT_ROOT / "frontend"

DATABASE_URL = os.getenv(
    "AI_INV_DATABASE_URL",
    "dbname=ai_investigation host=127.0.0.1 port=5432",
)

# Loopback-only binding (Section 16 Security)
BIND_HOST = "127.0.0.1"
BIND_PORT = int(os.getenv("AI_INV_PORT", "8765"))

# Optional local loopback LLM endpoint (Ollama native / llama-server OpenAI-compat)
# STRICTLY validated to loopback only (FR-14.2 zero-egress)
LLM_BASE_URL = os.getenv("AI_INV_LLM_URL", "http://127.0.0.1:11434")
LLM_MODEL_NAME = os.getenv("AI_INV_LLM_MODEL", "qwen3:8b")
MODEL_VERSION_FALLBACK = "qwen3:8b-local"
# Local CPU inference of an 8B model can take >25s for a cold prompt/120-token reply.
LLM_TIMEOUT_SEC = float(os.getenv("AI_INV_LLM_TIMEOUT", "180"))
LLM_PROBE_TIMEOUT_SEC = float(os.getenv("AI_INV_LLM_PROBE_TIMEOUT", "3"))
LLM_KEEP_ALIVE = os.getenv("AI_INV_LLM_KEEP_ALIVE", "30m")

# Ephemeral handshake secret optional in standalone dev mode (enabled by Tauri shell)
REQUIRE_HANDSHAKE = os.getenv("AI_INV_REQUIRE_HANDSHAKE", "false").lower() == "true"
HANDSHAKE_SECRET = os.getenv("AI_INV_HANDSHAKE_SECRET") or secrets.token_urlsafe(24)

EXACT_REPORT_DISCLAIMER = (
    "This document is a processed extract. Original files are preserved unaltered."
)
LEGAL_ADVISORY_EN = (
    "Advisory only — subject to verification by the Legal Cell."
)
LEGAL_ADVISORY_TA = (
    "ஆலோசனைக்காக மட்டுமே — சட்டப் பிரிவின் (Legal Cell) சரிபார்ப்புக்கு உட்பட்டது."
)
BSA63_DRAFT_BANNER = (
    "DRAFT ONLY — Confirm exact Section 63(4) BSA Schedule format and authorised "
    "Part B signatory requirements with the Legal Cell before execution."
)

for _dir in (DATA_ROOT, OUTPUTS_DIR, TEMPLATES_DIR, LOGS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)
