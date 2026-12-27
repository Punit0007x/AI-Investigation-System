# AI Investigation Chat & CoWork System — Architecture Specification (Rev 2)

> **Source Basis:** Derived from the *AI Investigation Chat & CoWork System — Functional Requirements* PDF (Sections 1–16, **FR-1.1 through FR-15.12** & Section 16 NFRs), hardened with legal, forensic, cryptographic, and AI-reliability review findings.
> **Confirmed Scope:** Cross-platform desktop (**Windows 10/11, Linux, macOS**), **local Tesseract `eng+tam` OCR in v1.0**, **BSA §63(4) certificate draft workflow**, **thin vertical-slice-first delivery**.

---

## 1. Executive Summary & Core Architectural Principles

The **AI Investigation Chat & CoWork System** is a **100% offline, single-machine local desktop application** for law enforcement Investigating Officers (IOs) and Administrators. It analyzes CDR, IPDR, CAF, bank statements, native/scanned PDFs, and images in **read-only mode** using a local **PostgreSQL 16+** database, local **Tesseract 5 (`eng+tam`) OCR**, and a **local open-weight LLM** supporting **Tamil, English, and Tamil–English mixed ("Tanglish")** interactions.

### Non-Negotiable Architectural Principles

| Principle | Architectural Enforcement | Driving FRs / Law |
| :--- | :--- | :--- |
| **Zero-Egress / Offline-First** | Loopback-only (`127.0.0.1`) binding with per-launch handshake secret; no outbound cloud SDKs; self-contained installer bundling runtime, DB, Tamil fonts, Tesseract `eng+tam`, and LLM weights. | FR-14.1–14.3, FR-15.1, FR-15.8 |
| **Immutable Evidence + TOCTOU Defense** | Assigned folder accessed strictly `O_RDONLY`; SHA-256 computed on first read **and re-verified during every parse and OCR run** (halting file on mismatch); system output root hard-excluded from scans. | FR-4.1, FR-4.2, FR-12.6 |
| **Statutory Admissibility Readiness** | Generates pre-filled **BSA 2023 Section 63(4) Schedule (Part A & Part B)** draft certificates carrying SHA-256 hashes and system/file metadata for manual signing by custodian & qualified expert (*Pune Bar Association v. UoI*, 2026 SCC OnLine SC 1297). Format verified with Legal Cell. | BSA §63(4), FR-4.1, FR-4.3 |
| **Tool-Card-First Grounding** | Tables, counts, totals, roles (`Caller`↔`Receiver`, `Debit`↔`Credit`), executed tool parameters, and correlations render **directly from deterministic SQL/Python JSON** in the UI. The LLM writes explanatory prose only—preventing swapped-role hallucinations from sneaking past numeric checks. | FR-7.3–7.4, FR-8.1–8.6, FR-15.4 |
| **Forensic Data Normalization** | Single canonical phone format (**E.164 digits without `+`**, e.g. `919876543210`); raw timestamp strings preserved alongside **UTC-normalized `TIMESTAMPTZ`** with explicit source timezone confirmation; **CGNAT-aware tiered IP matching** (IP+port+time vs ambiguous IP-only). | FR-2.4, FR-5.1–5.5, FR-8.3 |
| **Strict Case Isolation + Bounded Workflows** | Chat history/memory partitioned strictly by `case_id`. Cross-case linking exposes only structured `case_entities` owned by the same IO. Bounded multi-step workflows (e.g., *"Profile this suspect"*) run read-only checks, list gaps, draft notices, and **always stop for IO approval**. | FR-2.4, FR-11.1–11.3, FR-15.6 |
| **Backend RBAC & Signed Audit Anchor** | Server-side `IO` vs `ADMIN` enforcement (`403`); append-only `audit_log` with DB triggers, SHA-256 chain, **AND separately keyed Ed25519 chain-head checkpoints** exportable off-machine so even a DBA cannot silently rewrite history. | FR-1.1–1.3, FR-13.1–13.3 |
| **Zero Case Data Across ALL Logs** | Covers Python `app.log`, **PostgreSQL server logs** (`log_statement='none'`, `log_parameter_max_length=0`), AND **`llama-server` logs** (prompt/completion disk logging disabled). | Section 16 Security |

---

## 2. High-Level System Architecture

```mermaid
flowchart TB
    subgraph OS["Investigator Workstation — Windows / Linux / macOS (Offline)"]
        subgraph UI["Desktop Shell (Tauri v2) — Bilingual Tamil & English UI"]
            LoginUI["Auth & App-Lock Screen"]
            IOUI["IO Workspace: Cases, Intake, OCR Review, Tool-Card Chat, Workflows, Docs & BSA §63"]
            AdminUI["Admin Console: Users, Audit & Head-Sign Export, Anonymiser, Model Updater"]
        end

        subgraph LocalSvc["Local Backend Daemon (127.0.0.1 + Ephemeral Handshake)"]
            Auth["Auth, RBAC & 423 App-Lock Guard"]
            CaseMgr["Case & Cross-Case Entity Linker"]
            Scanner["RO Folder Scanner, TZ Confirm & SHA-256 Hasher"]
            JobMgr["Resumable Job Queue & Checkpointer"]
            Parser["Parsers (Re-hash on Read, E.164 Phone, IST→UTC TZ)"]
            OCREng["Local OCR v1.0 (Tesseract 5 eng+tam, Re-hash on Read)"]
            Analytics["Deterministic Analytics & CGNAT-Tiered Correlation"]
            AIOrch["Bounded Workflow & Tool-Card AI Orchestrator + Verifier"]
            DocGen["Template Engine, Report/Letter/Email + BSA §63 Drafts"]
            Anon["PII Anonymiser (Audit-Logged Raw Preview + Dual Sign-Off)"]
            Audit["Append-Only Hash-Chained Audit + Ed25519 Head Signer"]
            ModelMgr["Model Registry & SHA-256 Integrity Verifier"]
        end

        subgraph AIRuntime["Local Inference Runtime (Loopback Only — Prompt Logging OFF)"]
            LLM["llama-server (CPU / CUDA / Metal / Vulkan)"]
            Weights["Signed .modelpack (Gemma 4 / Qwen 3.5+ GGUF + Manifest)"]
        end

        subgraph Storage["Local Storage Layer"]
            PG[("Bundled PostgreSQL 16+ (Bind-Param Logging OFF)")]
            EvRO["Assigned Case Folder (READ-ONLY — Local/External Drive)"]
            OutDir["Managed Output Folder (Docs, BSA §63 Drafts, OCR Extracts, Audit Anchors)"]
            SysLogs["Operational Logs (ZERO Case Data Across ALL Processes)"]
        end
    end

    UI <-->|"Loopback HTTP + Ephemeral Token"| Auth
    Auth --> CaseMgr & Scanner & JobMgr & Analytics & AIOrch & DocGen & Anon & ModelMgr
    Auth --> Audit
    JobMgr --> Parser & OCREng
    Scanner -->|"O_RDONLY + SHA-256"| EvRO
    Parser -->|"O_RDONLY + Re-verify SHA-256"| EvRO
    OCREng -->|"O_RDONLY + Re-verify SHA-256"| EvRO
    OCREng -->|"processed extract (OCR)"| OutDir
    Parser & OCREng & CaseMgr & Analytics & AIOrch & DocGen & Audit --> PG
    AIOrch <-->|"127.0.0.1"| LLM
    ModelMgr -->|"Verify SHA-256 on load"| Weights
    LLM --- Weights
    DocGen -->|"Immutable version vN"| OutDir
    LocalSvc --> SysLogs
    PG -->|"Scrubbed errors only"| SysLogs
```

---

## 3. Forensic & Correctness Fixes (Rev 2)

### 3.1 BSA Section 63(4) Electronic Evidence Certificate Workflow
- **Legal Context:** Under **Section 63(4) of the Bharatiya Sakshya Adhiniyam, 2023 (BSA)** (upheld by the Supreme Court in *Pune Bar Association v. Union of India & Ors.*, May 2026, `2026 SCC OnLine SC 1297`), secondary electronic records require a Schedule certificate comprising:
  - **Part A:** Identifying details of the electronic record, device/system details, and **SHA-256 hash value**, signed by the custodian/person producing the record.
  - **Part B:** Technical process and integrity verification signed by a qualified **expert** *(per the Supreme Court's 2026 clarification, not exclusively limited to Section 79A IT Act labs—independent qualified experts may also certify)*.
- **Implementation:** Because the system already computes and re-verifies SHA-256 raw hashes, DocGen adds a dedicated **`BSA_63_CERTIFICATE_DRAFT`** document type (`bsa63_certificates` table) pre-filling file metadata, size, hash algorithm (`SHA-256`), raw hash digest, source device label, acquisition timestamp, and signature blocks for Part A and Part B.
- **Guardrail:** Always stamped as **Draft — confirm exact Schedule format and authorized Part B signatory requirements with the Legal Cell before court submission.** Separate from FR-4.3 letters/email drafts (which omit hashes).

### 3.2 Tool-Card-First Grounding (Fixing Role-Swap Blind Spots)
- Checking whether a numeric token appears *somewhere* in evidence cannot catch **swapped `calling` ↔ `called`**, **swapped `debit` ↔ `credit`**, or an LLM **choosing the wrong tool or date range**.
- **Solution:**
  1. Every assistant reply returns a structured **`tool_cards[]`** array directly from SQL/Python tool output (`executed_tool`, `executed_params` so IO immediately verifies target number/dates/window, structured table rows with explicit column headers like `Calling → Called` and `Debit` vs `Credit`, and exact citation tokens).
  2. The LLM produces **only explanatory prose** referring to those rendered cards (`[E1]..[En]`).
  3. Post-verifier performs **directional slot checks** (validating `(caller, receiver)` pairs and `(debit|credit, amount)` polarity tied to row IDs) in addition to numeric/token checks.
  4. **"Guaranteed ~100%" claims are removed:** FR-15.11 evaluates **Tool Selection Accuracy** and **Parameter Extraction Accuracy** as separate first-class benchmark metrics.

### 3.3 CGNAT-Aware IP Correlation & Timezone Normalization
- **CGNAT Reality:** Indian telecom operators routinely place thousands of subscribers behind one shared `public_ip` using Carrier-Grade NAT. Exact `public_ip`-only matching creates severe false positives.
- **Tiered Match Confidence (FR-8.3):**
  - **`STRONG`:** Same `public_ip` + matching `source_port` + overlapping session/timestamp window.
  - **`MEDIUM`:** Same `public_ip` + overlapping time window (port absent in one/both sources).
  - **`WEAK_CGNAT_AMBIGUOUS`:** Same `public_ip` only (no port/time overlap) — prominently flagged *"Shared CGNAT IP risk — verify port & timestamp before linking."*
- **Timezone Normalization at Import (FR-5.1–5.4):**
  - Every `case_files` record captures `source_timezone` (e.g., `Asia/Kolkata`, `UTC`, detected from file header/metadata or confirmed by IO before parse; `tz_assumed_flag = TRUE` if defaulted to IST).
  - Structured tables store **both** `raw_ts_text` (exact verbatim string from file for forensic fidelity) **and** normalized UTC `TIMESTAMPTZ` (`call_ts`, `session_start`, `session_end`, `txn_ts`) so cross-file CDR↔IPDR↔Bank correlations never silently drift by 5h 30m!

### 3.4 Single Canonical Phone Number Format
- **Rule (applied uniformly in parsers, `case_entities`, cross-case links, and analytics):**
  - Raw strings are preserved verbatim (`calling_number`, `called_number`, `phone_number`).
  - Canonical column (`calling_norm`, `called_norm`, `phone_norm`, `case_entities.normalized_value`) is **E.164 digits WITHOUT leading `+`**:
    - 10-digit Indian mobile (`^[6-9]\d{9}$`) → prepend `91` (e.g., `9876543210` → `919876543210`).
    - 11-digit starting with `0` (`^0[6-9]\d{9}$`) → strip `0`, prepend `91`.
    - `+91...` or `0091...` → strip `+` / `00` → `91XXXXXXXXXX`.
    - Non-Indian international numbers → strip `+` / `00` / separators, preserving country code digits.
  - Eliminates all ambiguity between `"last 10 digits"` and `"91 prefix"`.

### 3.5 Parse-Time & OCR-Time Hash Re-Verification (TOCTOU Defense)
- During `PARSE_FILE` and `OCR_FILE`, before committing output, the worker computes SHA-256 of the raw bytes read and compares it to `case_files.sha256_raw` recorded at scan time.
- On mismatch: abort processing that file immediately, set `status = 'TAMPER_WARNING'`, alert the IO, and append `FILE_INTEGRITY_MISMATCH` to `audit_log`.

### 3.6 Tamper-Evident Audit Head Signing (Defending Against DBA Rewrites)
- A local PostgreSQL superuser could theoretically disable triggers and rewrite the entire SHA-256 chain.
- **Mitigation:** Maintain a separate **Ed25519 signing key** stored in the OS Keystore (never in PostgreSQL or readable by the DB service). On scheduled intervals, session close, and every audit export, the backend signs `(last_audit_id, last_entry_hash, entry_count, signed_at)` into `audit_chain_checkpoints` AND lets Admins export a small **off-machine Audit Anchor Receipt (`.json` / printable digest)** for external custody. Verification checks both the internal hash chain AND the externally signed checkpoint heads!

### 3.7 Child-Process Zero-Case-Data Logging
- **Python backend:** Allow-listed structured log keys only; `show_locals=False` on exceptions.
- **PostgreSQL (`postgresql.conf` enforced on init):**
  ```ini
  log_statement = 'none'
  log_min_duration_statement = -1
  log_parameter_max_length = 0
  log_parameter_max_length_on_error = 0
  log_error_verbosity = terse
  logging_collector = on
  ```
- **`llama-server`:** Launched with `--log-disable` (or stdout piped to scrubber discarding prompts/completions), never `--verbose-prompt`, and zero disk slot-cache persistence across cases.

### 3.8 Anonymiser Raw-Data Visibility & Residual Risk (FR-15.6)
- Automated regex + DB dictionary + NER **cannot guarantee 100% recall** on free-text names/addresses, particularly **Tamil inflected/transliterated text**.
- **Governance Controls:**
  1. Every Admin raw-data preview writes **`ANON_PREVIEW_RAW_VIEW`** to `audit_log` (transparently recording that an Admin viewed unredacted text during review).
  2. Export supports **optional dual sign-off** (`io_signoff_by` + `admin_signoff_by`) — recommended default in policy settings.
  3. Residual entity scanner blocks export if any exact token from `case_entities` still appears in output.
  4. UI explicitly states automated redaction is assistive and requires line-by-line human inspection before off-machine transfer.

### 3.9 Bounded Agentic Workflows (Safety Over Autonomy)
- The system is intentionally a **grounded tool-calling assistant**, NOT an autonomous agent.
- Supported **bounded multi-step workflows** (triggered explicitly by the IO):
  - **`profile_suspect(phone)`:** runs `get_number_profile` → `get_call_rankings` → `find_cross_case_links` → `detect_investigation_gaps` → renders structured evidence cards + *draft* notices list → **stops for IO approval**.
  - **`trace_bank_trail(account_or_upi)`:** runs `detect_financial_patterns` → `correlate_calls_and_bank` → lists counterparties lacking statements → **stops for IO approval**.
- Workflows **never** auto-parse files, auto-link cases, auto-send emails, or finalize certificates/notices without explicit IO action.

---

## 4. Updated 2026 Local Model Candidates & Honest Hardware Tiers (FR-15.1, FR-15.12)

> [!WARNING]
> **Realistic CPU-Only Expectations:** On a **16 GB RAM CPU-only** workstation, **prompt prefill (time-to-first-token / TTFT)** can take **10–40+ seconds** when feeding a large evidence pack (2k–4k tokens) before the first word appears. Always keep evidence packs compact via SQL aggregation/pagination, and prefer **32 GB RAM with GPU/unified memory** for responsive interactive use.

### Candidate Open-Weight Families to Benchmark Offline (Tamil + English + Tanglish)

| Family (2026) | Key Local Sizes | Architecture Note | License |
| :--- | :--- | :--- | :--- |
| **Gemma 4** *(Apr 2026)* | E4B, **12B Unified**, **26B MoE (~3.8B active)**, 31B Dense | 26B MoE delivers high quality with low active compute per token; strong candidate for 24–32 GB workstations. | **Apache 2.0** |
| **Qwen 3.5** *(Feb 2026)* & newer Qwen open-weight releases | **27B Dense**, **35B-A3B MoE** *(plus verify smaller community checkpoints)* | Hybrid linear-attention + sparse MoE; verify exact license per checkpoint and benchmark Tamil/Tanglish script fidelity offline. | **Apache 2.0** *(standard open releases — verify exact checkpoint)* |

*Note: Exact model selection is locked only after Phase 0 offline benchmarking on the project's own synthetic Tamil, English, and Tanglish test set (FR-15.1, FR-15.11).*

### Revised Hardware Profiles

| Tier | CPU | RAM | GPU / VRAM | Disk (SSD) | Recommended Model Class | Expected Experience |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Minimum (CPU-Only — constrained)** | 8-core x64 (AVX2) | 16 GB | None | 60 GB NVMe | Gemma 4 E4B / small ~4B–9B Q4_K_M | Tool tables: < 2s; **LLM TTFT slow (10–40s on long evidence)**; streaming ~5–12 tok/s. |
| **Operational Baseline (Recommended)** | 8–12 core modern | 32 GB | 12–16 GB VRAM or Apple Silicon 24–32 GB | 100 GB NVMe | Gemma 4 12B or 26B MoE (~3.8B active) / Qwen 3.5 MoE Q4_K_M | Tool tables: < 2s; TTFT 1–4s; crisp Tamil/Tanglish synthesis & drafting. |
| **High-Accuracy Workstation** | 12–16 core | 64 GB | 24+ GB VRAM or Apple Max 64 GB | 200 GB NVMe | Gemma 4 31B Dense / Qwen 3.5 27B–35B-A3B Q4_K_M–Q5_K_M | Fastest prefill, best drafting nuance, heavy multi-page OCR parallelism. |

---

## 5. Linked Detailed Specs

- **PostgreSQL 16+ DDL:** [database/schema.sql](database/schema.sql)
- **OpenAPI 3.1.0 Contract:** [api/openapi.yaml](api/openapi.yaml)
- **AI Guardrails, Tool-Card Contract & Eval Rubric:** [ai-governance/model-eval-and-guardrails.md](ai-governance/model-eval-and-guardrails.md)
- **Vertical-Slice-First Build Plan:** [implementation-plan.md](implementation-plan.md)
