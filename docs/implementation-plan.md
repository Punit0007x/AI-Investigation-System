# Cross-Platform Implementation Plan — Vertical-Slice First (Rev 2)

**Targets:** Windows 10/11 (x64), Linux (x64, AppImage/DEB), macOS (Apple Silicon & x64 DMG)
**OCR Scope:** Local **Tesseract 5 (`eng+tam`)** included in **v1.0** (FR-6.1 – FR-6.5)
**Legal Readiness:** **BSA 2023 Section 63(4) Schedule certificate draft** (Part A + Part B)

> **Why Vertical-Slice First?** Instead of building every parser, admin screen, and packaging detail before seeing the LLM in action, **Phase 1 delivers one thin end-to-end path** (1 CDR format + 1 bank layout + hashing/re-hashing + 3 core queries + cited tool-card chat + 1 notice + BSA §63 draft). That exposes Tamil/Tanglish accuracy, tool-selection bugs, role-swap errors, and CPU TTFT latency **in week 1–2 rather than month 3**.

---

## 1. Cross-Platform OS Abstraction Matrix

| Concern | Windows 10/11 | Linux | macOS |
| :--- | :--- | :--- | :--- |
| **App Data Root** | `%LOCALAPPDATA%\AIInvestigation\` | `~/.local/share/ai-investigation/` | `~/Library/Application Support/AIInvestigation/` |
| **Read-Only Handle** | `os.open(p, O_RDONLY \| O_BINARY)` | `os.open(p, O_RDONLY)` | `os.open(p, O_RDONLY)` |
| **OS Keystore (DB creds + Ed25519 audit key)** | Windows Credential Manager (`DPAPI`) | Secret Service (`libsecret`) | macOS Keychain |
| **WebView (Tauri v2)** | WebView2 | WebKitGTK 4.1 | WKWebView |
| **Local LLM** | `llama-server.exe` (CPU/CUDA/Vulkan) | `llama-server` (CPU/CUDA/Vulkan) | `llama-server` (Metal/CPU) |
| **Tesseract OCR (`eng+tam`)** | Bundled `tesseract.exe` + `tessdata/` | Bundled `tesseract` + `tessdata/` | Bundled `tesseract` + `tessdata/` |
| **Tamil PDF Shaping** | WeasyPrint + Pango/HarfBuzz + `Noto Sans Tamil` | WeasyPrint + Pango/HarfBuzz + `Noto Sans Tamil` | WeasyPrint + Pango/HarfBuzz + `Noto Sans Tamil` |
| **Child-Process Logging** | PG: `log_statement='none'`, `log_parameter_max_length=0` · `llama-server`: `--log-disable` · Python: allowlist filter | Same | Same |
| **Installer** | Signed `.msi` / NSIS `.exe` | `.AppImage` + `.deb` | Signed `.dmg` |

---

## 2. Reordered Phase Roadmap

### Phase 0 — Environment, Synthetic Corpus & 2026 Model Benchmark
- [ ] **0.1** Build **synthetic, lawful test corpus** (FR-15.7): 100k-row CDR (with metadata headers & IST timestamps), 1 IPDR (with shared CGNAT public IPs + ports), 1 CAF, 1+ bank layouts (with debit/credit polarity traps), scanned Tamil+English PDF/image, and bilingual Q&A ground truth.
- [ ] **0.2** Benchmark **Gemma 4** (`E4B`, `12B`, `26B MoE`) and **Qwen 3.5** (`27B` / `35B-A3B MoE` or smaller open checkpoints) offline via `llama-server`. Measure **Tamil/Tanglish fluency, tool selection accuracy, parameter extraction, and real TTFT on 16 GB CPU-only vs GPU/Apple Silicon**. Lock base model & license (**FR-15.1, 15.2, 15.12**).
- [ ] **0.3** Verify **Tesseract 5 (`eng+tam`)** and **WeasyPrint + `Noto Sans Tamil`** ligature shaping on target OSes.
- [ ] **0.4** Confirm **BSA §63(4) Schedule certificate draft** wording and Part B expert requirements with Legal Cell.

**Exit Gate:** Base model chosen from measured Tamil/Tanglish + TTFT data; zero-egress config verified.

---

### Phase 1 — Thin End-to-End Vertical Slice *(Prove Value & Expose Risks Early!)*
**Scope:** Shortest working path from raw evidence file to cited answer, notice, and BSA §63 draft.
- [ ] **1.1** Stand up FastAPI loopback daemon (`127.0.0.1` + `X-App-Handshake`), PostgreSQL with `docs/database/schema.sql`, hardened zero-PII logging across Python + PG + `llama-server`.
- [ ] **1.2** Minimal Auth (IO login, `argon2id`, session token) + Case creation + manual RO folder link.
- [ ] **1.3** Raw-byte SHA-256 on first read **+ re-verify SHA-256 at parse time** (`TAMPER_WARNING` on mismatch) + `source_timezone` confirm (`IST` default, UTC stored + raw string preserved).
- [ ] **1.4** **One CDR CSV parser** (metadata header skip + canonical `normalize_phone_e164` = `91XXXXXXXXXX`) + **One Bank CSV/PDF layout** + `import_rejections` summary.
- [ ] **1.5** **Three core deterministic queries:** `get_number_profile`, `get_call_rankings`, `correlate_calls_and_bank`.
- [ ] **1.6** **Tool-card-first cited chat** (`llama-server`): UI renders exact tables/roles/executed params from JSON; LLM explains only; post-verifier checks citations + caller↔receiver + debit↔credit + unprompted legal blocker.
- [ ] **1.7** Generate **1 official notice (PDF/DOCX)** (FR-4.3 omits hashes/disclaimer) + **1 BSA §63(4) certificate DRAFT** (pre-filled Part A + Part B with SHA-256 hashes).

**Exit Gate:** Real end-to-end demo running completely offline — exposes TTFT latency, Tamil rendering, role-swap accuracy, and tool-selection precision immediately!

---

### Phase 2 — Full Security, Audit Head-Signing & RBAC Hardening
- [ ] **2.1** Full `IO` vs `ADMIN` backend RBAC (`403` sweep across every route) + app-only inactivity lock (`423 Locked`, default 30 min) (**FR-1.2–1.4**).
- [ ] **2.2** Admin User Management (`/admin/users`).
- [ ] **2.3** `audit_log` hash-chain verifier + **OS-Keystore Ed25519 chain-head signer** (`audit_chain_checkpoints`) + off-machine anchor receipt export (**FR-13.1–13.3**).

**Exit Gate:** `ADMIN` receives `403` on all IO routes; DB trigger blocks `UPDATE`/`DELETE`/`TRUNCATE`; signed head checkpoint detects simulated trigger-disable + chain rewrite.

---

### Phase 3 — Full Format Expansion, Resumable Jobs & Cross-Case Linker
- [ ] **3.1** Resumable `FOR UPDATE SKIP LOCKED` job worker with `checkpoint_offset` crash resume (**Section 16**).
- [ ] **3.2** Expand parsers: **CDR (`XLSX`/`XLS`, 100k rows via `COPY` < 60s)**, **IPDR**, **CAF (`CSV`/`XLSX`/text PDF)**, additional **Indian Bank YAML profiles + generic PDF fallback**.
- [ ] **3.3** Magic-byte classifier + IO record-type override + hard exclusion of `outputs/` folder (**FR-3.1–3.5, FR-12.6**).
- [ ] **3.4** **CGNAT-tiered IP correlation** (`STRONG` / `MEDIUM` / `WEAK_CGNAT_AMBIGUOUS`) + UTC-normalized cross-record correlation (**FR-8.3**).
- [ ] **3.5** Normalized `case_entities` index + `find_cross_case_links()` (same IO only, canonical `91XXXXXXXXXX`) (**FR-2.4**).
- [ ] **3.6** Full FR-8.4 & FR-8.5 telecom/financial patterns + FR-9 gap detectors + structured summary.

**Exit Gate:** 100k CDR parses < 60s; mid-batch crash resumes with zero duplicates; CGNAT IP-only matches display ambiguity warning; IST vs UTC files correlate accurately.

---

### Phase 4 — Local OCR Module v1.0 (Tesseract `eng+tam`)
- [ ] **4.1** Scanned/mixed PDF & image detection → `NEEDS_OCR` (**FR-6.1**).
- [ ] **4.2** Re-verify SHA-256 on OCR read + page-by-page Tesseract `eng+tam` with per-page & per-word confidence + bounding boxes (**FR-6.2**).
- [ ] **4.3** Separate storage labelled **`"processed extract (OCR)"`** (**FR-6.3**).
- [ ] **4.4** Low-confidence review gate (`ocr_min_confidence`, default `80`) + side-by-side crop review UI (**FR-6.4**).
- [ ] **4.5** Chat OCR badges + confidence score injection (**FR-6.5**).

---

### Phase 5 — Full DocGen, Bounded Workflows, Anonymiser & Model Updater
- [ ] **5.1** Reusable template store, missing-field blocking preflight, plain-text email drafts (no SMTP!), immutable versioning `v1→v2→...` (**FR-4.3–4.4, FR-12.1–12.6**).
- [ ] **5.2** Bounded workflows (`profile_suspect`, `trace_bank_trail`) pausing in `AWAITING_IO_APPROVAL` for IO confirmation.
- [ ] **5.3** **Admin Anonymisation Pipeline** with `ANON_PREVIEW_RAW_VIEW` audit logging, optional **dual IO+Admin sign-off**, residual entity blocker, and explicit Tamil free-text manual-review warning (**FR-15.6**).
- [ ] **5.4** Signed `.modelpack` offline installer + SHA-256 verification + activate/rollback (**FR-15.8–15.9**).

---

### Phase 6 — Cross-Platform Packaging, Air-Gapped Hardening & Acceptance
- [ ] **6.1** Build offline installers for Windows (MSI/NSIS), Linux (AppImage/DEB), and macOS (DMG).
- [ ] **6.2** Air-gapped verification (network disabled) across all IO & Admin workflows.
- [ ] **6.3** Security sweep: loopback-only ports, RBAC `403`, zero PII across **Python + PostgreSQL + `llama-server` logs**, TOCTOU tamper test, audit head-signature verification.
- [ ] **6.4** Run full **Rev 2 FR-15.11 evaluation harness** (including tool selection, parameter extraction, role-swap, CGNAT labeling, and 16 GB CPU TTFT latency) + compile Model Card (**FR-15.10–15.11**).
- [ ] **6.5** Bilingual UAT (plain Tamil & English UI) with non-technical officers.
