# Full Fixed Report — AI Investigation Chat & CoWork System

**Date:** 2026-12-23  
**Root:** `/Users/punit007x/Desktop/AI-Investigation-System`  
**Scope:** Remediation of all five issues identified in the initial folder audit, plus full verification and updated runbook.  
**Result:** ✅ All 5 issues fixed; both E2E suites pass; live local LLM chat verified; audit chain + Ed25519 checkpoints valid.

---

## Executive Summary

| # | Issue Found | Status | Key Artifacts |
| :--- | :--- | :--- | :--- |
| 1 | `backend/requirements.txt` incomplete (6 runtime deps missing) | ✅ Fixed | `backend/requirements.txt` |
| 2 | Repeated `LLM_OLLAMA_TIMEOUT` / `LLM_OLLAMA_FALLBACK` in `data/logs/app.log` (25s timeout vs CPU inference) | ✅ Fixed | `backend/app/config.py`, `backend/app/ai_orchestrator.py` |
| 3 | `run.sh` macOS/Brew-only; no Tauri desktop shell | ✅ Fixed | `run.sh`, `run.ps1`, `src-tauri/*`, `frontend/package.json`, `README.md` |
| 4 | Dummy 26-byte placeholder GGUF weights posing as a real modelpack | ✅ Fixed | `data/models/tn-local-qwen3-8b_1.0.0/`, `sample_evidence/sample_modelpack/manifest.json`, `backend/tests/test_full_system.py`, `model_releases` DB |
| 5 | Plaintext Ed25519 signing key `data/keystore/audit_ed25519.pem` | ✅ Fixed | `backend/app/keystore.py`, `backend/app/audit_signer.py`, `data/keystore/audit_ed25519.pem.enc`, `data/keystore/audit_ed25519_pub.pem` |

No cloud or external network access was used for any fix; the real model weights were copied offline from the already-installed local Ollama runtime.

---

## Fix 1 — Complete Python Dependency Manifest

**Root cause:** `backend/app/*.py` imported `cryptography`, `fitz` (PyMuPDF), `fpdf`, `openpyxl`, `PIL` (Pillow), and `yaml` (PyYAML), but `backend/requirements.txt` listed only 9 of the 15 direct third-party dependencies. A fresh clone could not start.

**Change (`backend/requirements.txt`):** Added with floors consistent with the working venv:
```
cryptography>=42.0
PyMuPDF>=1.24
fpdf2>=2.8
openpyxl>=3.1
Pillow>=10.0
PyYAML>=6.0
```
**Verification:** Import smoke check in `run.sh` now covers all 12 direct import names; `python -m compileall -q backend/app backend/tests` → `PY_COMPILE_OK`; both E2E suites pass.

---

## Fix 2 — LLM Timeout / Fallback Storms

**Root cause:** `_call_local_llm()` used a hard-coded 25-second HTTP timeout while local CPU inference of `qwen3:8b` takes ~0.3 s/token (measured 5.85 s for a 12-token routing reply; a 120-token narrative can exceed 25 s on cold start). `data/logs/app.log` showed repeated `LLM_OLLAMA_FALLBACK`, `LLM_OAI_FAIL`, and `LLM_OLLAMA_TIMEOUT` events.

**Changes:**
- `backend/app/config.py`: added configurable, loopback-only settings:
  - `LLM_TIMEOUT_SEC` (`AI_INV_LLM_TIMEOUT`, default `180`)
  - `LLM_PROBE_TIMEOUT_SEC` (`AI_INV_LLM_PROBE_TIMEOUT`, default `3`)
  - `LLM_KEEP_ALIVE` (`AI_INV_LLM_KEEP_ALIVE`, default `30m`)
- `backend/app/ai_orchestrator.py`:
  - Replaced bare `timeout=25.0` with `httpx.Timeout(connect=5.0, read=LLM_TIMEOUT_SEC, write=10.0, pool=5.0)` on both `/api/chat` and `/v1/chat/completions`.
  - Replaced `timeout=1.5` probes with `httpx.Timeout(LLM_PROBE_TIMEOUT_SEC, connect=1.0)`.
  - Uses `LLM_KEEP_ALIVE` and pre-warms the model in `run.sh`.
  - Timeout logging remains `LLM_OLLAMA_TIMEOUT` with no prompt/case data (zero-PII log invariant preserved).

**Verification:** Live in-process chat against the updated code:
```
HTTP 200   ELAPSED 4.9 s
USED_LLM True   MODEL ollama:qwen3:8b   INTENT get_number_profile
CONTENT: The number 919876543210 made 9 outgoing calls and received 4 incoming calls.
         The number 919123456780 called 919876543210 twice and received a call
         forward from it. ([E1], [E2], [E3])
```
`data/logs/app.log` tail shows **zero** new timeout/fallback events after the fix (last failure at 16:25 UTC; subsequent startup/stop events clean).

---

## Fix 3 — Cross-Platform Launchers + Tauri v2 Desktop Shell

**Root cause:** `run.sh` assumed macOS Homebrew (`brew services start postgresql@19`, `brew services start ollama`) and hardcoded Python 3.15 venv path; no Windows launcher and no Tauri shell existed despite the README's Tauri v2 design decision.

**Changes:**
- **`run.sh` (rewritten, portable):** `bash -n` clean. Finds `python3`/`python`, creates/reuses `backend/.venv`, verifies dependencies **without performing any download** (explicit offline wheelhouse hint if missing), detects/starts local PostgreSQL via Homebrew (macOS), `pg_ctlcluster`/`systemctl` (Linux), or `AI_INV_PGDATA` via `pg_ctl`, honours `AI_INV_DATABASE_URL`, detects Ollama (`11434`) or `llama-server` (`8080`), pre-warms the model, migrates the audit keystore, and binds `127.0.0.1:${AI_INV_PORT:-8765}` via `$PYTHON -m uvicorn`.
- **`run.ps1` (new):** Native Windows PowerShell 5.1+ equivalent (venv, dependency check, `Start-Service postgresql-*`, `createdb`, Ollama serve, keystore migration, uvicorn loopback).
- **`src-tauri/` (new Phase 6 scaffold):** `Cargo.toml`, `build.rs`, `tauri.conf.json`, `capabilities/default.json`, `src/main.rs`, `src/lib.rs` — spawns `run.sh`/`run.ps1`, waits for `127.0.0.1:8765`, opens the window with a loopback-only CSP, and terminates the backend on exit. `frontend/package.json` adds `tauri:dev` / `tauri:build` scripts.
- **`README.md`:** New "Running Offline (Cross-Platform)" section with commands, env var table, keystore guidance, and modelpack provenance.

**Verification:** `bash -n run.sh` → `RUN_SH_SYNTAX_OK`; all JSON configs parse cleanly; `./run.sh` preflight executed through PostgreSQL check, model pre-warm, `KEYSTORE_ALREADY_ENCRYPTED`, and uvicorn startup (bind intentionally failed only because the pre-existing server already holds port 8765).

---

## Fix 4 — Real Local Model Weights & Honest Test Fixture

**Root cause:** `data/models/tn-local-gemma4-eval_1.0.0/weights/model.gguf` and `sample_evidence/sample_modelpack/weights/model.gguf` were both 26-byte `GGUF-SYNTHETIC-TEST-BUNDLE` placeholders, yet their manifests claimed `gemma-4-12b` / `Apache-2.0` / `Q4_K_M`. `model_releases` contained a registered dummy model.

**Changes:**
- Located the real local `qwen3:8b` GGUF blob in `~/.ollama/models/blobs/sha256-a3de86cd...` (4.9 GB, verified SHA-256, Apache-2.0, Q4_K_M, 8.2B params) and created an APFS clone at `data/models/tn-local-qwen3-8b_1.0.0/weights/model.gguf`, with an accurate `manifest.json` (`base_model.name = "qwen3:8b (Qwen3 8B, 8.2B params)"`, real SHA-256 `a3de86cd1c132c822487ededd47a324c50491393e6565cd14bafa40d0b8e686f`).
- Removed the fake `tn-local-gemma4-eval_1.0.0` directory and its `model_releases` row.
- Installed + activated the real `tn-local-qwen3-8b` release through `/api/v1/admin/models/install` and `/activate` (SHA-256 verified by `model_manager.py`, bundle digest `24553a1f0ae7d379259f4248cf689c891e5049461caeaf5c5f06a9788df3bf0c`).
- Relabelled `sample_evidence/sample_modelpack/` as `synthetic-test-modelpack` 0.0.1 with `"synthetic_fixture": true` and explicit "not a runnable model" note; updated `backend/tests/test_full_system.py` to generate and assert against this fixture instead of pretending it is Gemma 4.

**Verification:** Real model is active in `model_releases`; `test_full_system.py` passes manifest SHA-256 verification of the fixture; real chat generated an LLM answer via `ollama:qwen3:8b`.

---

## Fix 5 — Encrypted Audit Signing Keystore (No Plaintext Private Key)

**Root cause:** `data/keystore/audit_ed25519.pem` stored the Ed25519 private key in cleartext (only `0600` permissions), protecting checkpoints solely by filesystem ACLs.

**Changes (`backend/app/keystore.py`, new; `backend/app/audit_signer.py`, updated):**
- Private key is sealed in `data/keystore/audit_ed25519.pem.enc` (mode `0600`) using **AES-256-GCM** with a 32-byte key derived by **scrypt** (`n=32768, r=8, p=1`), fresh 16-byte salt and 12-byte nonce per encryption.
- Passphrase is never written to disk in plaintext. Resolution order: `AI_INV_KEYSTORE_PASS` → macOS Keychain (`security`) → Linux Secret Service (`secret-tool`) → Windows DPAPI (`ProtectedData`, `CurrentUser`). On first run, a random 48-byte passphrase is generated and stored in the OS secret store.
- **Automatic migration:** existing plaintext `audit_ed25519.pem` is loaded, encrypted to `.enc`, then overwritten with zeros and unlinked — preserving the exact same key ID (`356907562feec6cb`) so all prior Ed25519 checkpoints remain verifiable.
- Public key written to `data/keystore/audit_ed25519_pub.pem` so `verify_chain_and_checkpoints()` verifies signatures **without unlocking the private key**. If no passphrase source exists, signing fails closed rather than regenerating a key.
- CLI: `cd backend && .venv/bin/python -m app.keystore status|migrate`; `run.sh` / `run.ps1` call `migrate` on startup.

**Verification:**
```
ENCRYPTED_KEY_PRESENT=True
PLAINTEXT_KEY_PRESENT=False
PUBLIC_KEY_PRESENT=True
KEY_ID=356907562feec6cb
```
```
VERIFY {'is_valid': True, 'entries_checked': 338, 'first_broken_id': None,
        'reason': 'OK', 'checkpoints_checked': 4, 'checkpoint_errors': []}
```
Includes checkpoint 4 signed **after** migration with the encrypted key, plus all 3 pre-migration checkpoints.

---

## Full Verification Matrix

| Check | Command | Result |
| :--- | :--- | :--- |
| Python syntax | `backend/.venv/bin/python -m compileall -q backend/app backend/tests` | ✅ `PY_COMPILE_OK` |
| Shell syntax | `bash -n run.sh` | ✅ `RUN_SH_SYNTAX_OK` |
| JSON configs | `json.load` on 5 Tauri/package/manifest files | ✅ all valid |
| Keystore status | `cd backend && .venv/bin/python -m app.keystore status` | ✅ encrypted, no plaintext, pub key present |
| Phase 1 Vertical Slice E2E | `cd backend && .venv/bin/python tests/test_vertical_slice.py` | ✅ `ALL PHASE 1 VERTICAL-SLICE E2E CHECKS PASSED!` |
| Full System E2E (Phases 1–5) | `cd backend && .venv/bin/python tests/test_full_system.py` | ✅ `ALL FULL-SYSTEM (PHASES 1-5) E2E CHECKS PASSED!` |
| Live LLM chat | In-process `TestClient` chat `"Who called 9876543210?"` | ✅ 4.9 s, `used_generative_llm=True`, cited answer |
| Audit chain + checkpoints | `GET /api/v1/admin/audit-log/verify` | ✅ 338 entries, 4 checkpoints, 0 errors |
| Health endpoint | `GET http://127.0.0.1:8765/api/v1/health` | ✅ `db_ready:true, ocr_ready:true, offline_mode:true` |
| Zero-PII log check | asserted in `test_vertical_slice.py` | ✅ no phone numbers / names in `data/logs/app.log` |
| Launcher preflight | `./run.sh` | ✅ all preflight steps OK (bind refused only because port 8765 already occupied by prior server) |

---

## Repository Inventory (Post-Fix)

93 files excluding `backend/.venv`, `__pycache__`, and `.DS_Store`:

- **Docs & spec:** `README.md`, `Agentic AI for Cybercrime Investigation.pdf`, `docs/architecture.md`, `docs/api/openapi.yaml` (1243 lines), `docs/database/schema.sql` (1167 lines), `docs/fr-traceability-matrix.md`, `docs/implementation-plan.md`, `docs/ai-governance/model-eval-and-guardrails.md`, `docs/FIXED_REPORT.md` (this file).
- **Backend (17 app modules + 4 bank profiles + 2 E2E suites):** `backend/app/{main,config,db,security,logging_utils,normalizers,keystore,audit_signer,parsers,parsers_full,analytics,analytics_full,ocr_engine,ai_orchestrator,docgen,docgen_full,anonymiser,model_manager}.py`, `backend/app/bank_profiles/*.yaml`, `backend/requirements.txt`, `backend/tests/test_{vertical_slice,full_system}.py`.
- **Frontend & desktop shell:** `frontend/index.html` (995 lines, bilingual UI), `frontend/package.json`, `src-tauri/{Cargo.toml,build.rs,tauri.conf.json,capabilities/default.json,src/main.rs,src/lib.rs}`.
- **Launchers:** `run.sh`, `run.ps1`.
- **Runtime data & fixtures:** `data/keystore/` (encrypted key + public key), `data/models/tn-local-qwen3-8b_1.0.0/` (real 4.9 GB GGUF), `data/models/synthetic-test-modelpack_0.0.1/` (tiny test fixture), `data/exports/`, `data/outputs/`, `data/logs/app.log`, `sample_evidence/CR-102-2026/*`, `sample_evidence/CR-205-2026/case2_ipdr.csv`, `sample_evidence/sample_modelpack/*`.

---

## Runbook

```bash
# Start (macOS / Linux / WSL / Git Bash)
./run.sh

# Start (Windows PowerShell)
powershell -ExecutionPolicy Bypass -File .\run.ps1

# Verify dependencies at runtime
cd backend && .venv/bin/python -c 'import fastapi, uvicorn, psycopg, cryptography, fitz, fpdf, openpyxl, PIL, yaml, httpx, bcrypt, docx'

# Keystore status / manual migration
cd backend && .venv/bin/python -m app.keystore status
cd backend && .venv/bin/python -m app.keystore migrate

# Run full verification suite
cd backend && .venv/bin/python tests/test_vertical_slice.py
cd backend && .venv/bin/python tests/test_full_system.py
```

**Environment overrides:** `AI_INV_DATABASE_URL`, `AI_INV_PGDATA`, `AI_INV_DB_NAME`, `AI_INV_LLM_URL`, `AI_INV_LLM_MODEL`, `AI_INV_LLM_TIMEOUT` (180), `AI_INV_LLM_PROBE_TIMEOUT` (3), `AI_INV_LLM_KEEP_ALIVE` (30m), `AI_INV_KEYSTORE_PASS`, `AI_INV_PORT` (8765).

---

## Residual Caveats / Next Steps

1. **Restart the already-running server on port 8765** to load the updated code; the current PID 53379 was started before these fixes (pre-warm + 180 s LLM timeout only take effect after restart).
2. **Tauri v2 shell scaffold is not compiled here** — this machine has `node`/`npm` but no Rust toolchain (`cargo`/`rustc` absent) and no offline crate/npm cache. Run `cd frontend && npm install && npm run tauri:dev` once Rust + `@tauri-apps/cli` are provisioned. The JSON configs were validated.
3. **`run.ps1` was syntax-reviewed but not executed on Windows** (no Windows host available here); it targets PowerShell 5.1+ and standard local PostgreSQL/Ollama service names.
4. **Keystore portability:** the encrypted key's passphrase lives in this machine's macOS Keychain (`ai-investigation-keystore` / `audit-signing-key`). On another machine, export `AI_INV_KEYSTORE_PASS` with the same passphrase (or provision the OS secret store) to sign new checkpoints; the public key alone is sufficient to verify existing ones.
5. **Bundled real model weights are 4.9 GB**; `data/models/tn-local-qwen3-8b_1.0.0/` now contains a full standalone GGUF copy. Keep it excluded from evidence folder scans (already enforced by FR-12.6 output isolation).
