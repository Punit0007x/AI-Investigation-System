# Requirement-by-Requirement Traceability & Gap Matrix (Rev 2)

Maps every requirement in the *AI Investigation Chat & CoWork System — Functional Requirements* PDF (Sections 1–16) plus statutory **BSA §63(4)** compliance to our Rev 2 specs and Phase 1 Vertical Slice status.

| ID | Requirement Summary | Priority | Status in Spec | Phase 1 Vertical Slice | Primary File / Mechanism |
| :--- | :--- | :--- | :--- | :--- | :--- |
| FR-1.1 | Username + password login before case access | Mandatory | ✅ Covered | ✅ Live | `auth_sessions`, `/auth/login` |
| FR-1.2 | Two roles: IO and Administrator | Mandatory | ✅ Covered | ✅ Live | `user_role` enum (`IO`, `ADMIN`) |
| FR-1.3 | Backend RBAC; Admin blocked from chat/parse/docgen | Mandatory | ✅ Covered | ✅ Live (`403`) | `require_io` / `require_admin` FastAPI deps |
| FR-1.4 | Hashed passwords + app-only idle lock (30 min) | Mandatory | ✅ Covered | ✅ Live (`423`) | `bcrypt`, `/auth/lock`, `/auth/unlock` |
| FR-2.1 | IO creates cases with crime no, date, station, district, desc | Mandatory | ✅ Covered | ✅ Live | `cases`, `POST /cases` |
| FR-2.2 | Exactly 1 manually selected folder per case | Mandatory | ✅ Covered | ✅ Live | `UNIQUE(evidence_folder_path)` |
| FR-2.3 | List cases with status/activity; reopen with history | Mandatory | ✅ Covered | ✅ Live | `GET /cases`, `GET /cases/{id}` |
| FR-2.4 | Separate chat memory + cross-case common data links | Mandatory | ✅ Covered | ⏳ Phase 3 | `case_entities`, `find_cross_case_links()` |
| FR-3.1 | Scan folder & detect file types | Mandatory | ✅ Covered | ✅ CSV slice | `POST /cases/{id}/scan` |
| FR-3.2 | Inventory table awaiting IO instruction | Mandatory | ✅ Covered | ✅ Live | `GET /cases/{id}/files` |
| FR-3.3 | Confirm & select subset before parsing | Mandatory | ✅ Covered | ✅ Live | `POST /cases/{id}/parse` |
| FR-3.4 | Classify CDR/IPDR/CAF/Bank/Other + IO override | Mandatory | ✅ Covered | ✅ Live | Header scorer + `PATCH .../record-type` |
| FR-3.5 | Skip unsupported/unreadable files with reason | Mandatory | ✅ Covered | ✅ Live | `skip_reason`, non-halting batch loop |
| FR-4.1 | Raw-byte SHA-256 on first read + TOCTOU re-check | Mandatory | ✅ Covered | ✅ Live | `hash_verified_at_parse` / `sha256_raw` |
| FR-4.2 | Read-only folder access; never modify originals | Mandatory | ✅ Covered | ✅ Live | `os.open(..., O_RDONLY)` |
| FR-4.3 | Reports: hashes+disclaimer; Letters/Emails: omit both | Mandatory | ✅ Covered | ✅ Live | `docgen.py` + `chk_fr_4_3_report_metadata` |
| FR-4.4 | Generated docs hashed, logged, versioned (no overwrite) | Mandatory | ✅ Covered | ✅ Live | `uq_doc_group_version`, `generated_documents` |
| BSA §63(4) | Statutory Schedule certificate draft (Part A + Part B) | **Added (2026 law)** | ✅ Covered | ✅ Live (DRAFT) | `bsa63_certificates`, `POST .../bsa63-draft` |
| FR-5.1 | CDR CSV/XLSX/XLS incl. metadata lines above header | Mandatory | ✅ Covered | ✅ CSV Live | `parsers.py` metadata header skip + E.164 norm |
| FR-5.2 | IPDR parsing (IPs, ports, session, volume, NAT/public IP) | Mandatory | ✅ Covered | ⏳ Phase 3 | `ipdr_records` + `find_ip_correlations()` |
| FR-5.3 | CAF extraction (11 subscriber fields) | Mandatory | ✅ Covered | ⏳ Phase 3 | `caf_records` |
| FR-5.4 | Bank statements (multi-layout CSV/XLSX/PDF) | Mandatory | ✅ Covered | ✅ CSV Live | `bank_transactions` + balance warning |
| FR-5.5 | Row/page provenance link per parsed row | Mandatory | ✅ Covered | ✅ Live | `source_row_no`, `raw_row_json` |
| FR-5.6 | Import summary + rejections with reasons | Mandatory | ✅ Covered | ✅ Live | `import_rejections`, `GET .../import-summary` |
| FR-6.1–6.5 | Local Tesseract `eng+tam` OCR + confidence gate | Optional (in v1.0) | ✅ Covered | ⏳ Phase 4 | `ocr_pages`, `ocr_fields` |
| FR-7.1–7.5 | Chat in Tamil/English/mixed, cited, refusal, follow-ups | Mandatory | ✅ Covered | ✅ Live (tool-card) | `ai_orchestrator.py` + UI tool cards |
| FR-8.1 | Suspect/number profile | Mandatory | ✅ Covered | ✅ Live | `get_number_profile` |
| FR-8.2 | Frequency & ranking (top, busiest, window, first/last) | Mandatory | ✅ Covered | ✅ Live | `get_call_rankings` |
| FR-8.3 | Cross-record correlation (UTC-norm + CGNAT-tiered IP) | Mandatory | ✅ Covered | ✅ Call↔Bank Live | `correlate_calls_and_bank`, `find_ip_correlations` |
| FR-8.4–8.5 | Call forwarding, night, spikes, rapid Dr/Cr, round sums | Mandatory | ✅ Covered | ⏳ Phase 3 | Deterministic pattern tools |
| FR-8.6 | Indicators only (no conclusions of guilt) | Mandatory | ✅ Covered | ✅ Live | `classification` + post-verifier guard |
| FR-9.1–9.3 | "What next?" guidance + structured summary | Mandatory | ✅ Covered | ⏳ Phase 3 | `detect_investigation_gaps` |
| FR-10.1–10.2 | Legal provisions ONLY on request + Legal Cell advisory | Mandatory | ✅ Covered | ✅ Live | Pre-flight gate + regex blocker + banner |
| FR-11.1–11.3 | Per-case PG chat history + summaries + strict isolation | Mandatory | ✅ Covered | ✅ Live (history) | `chat_messages` partitioned by `case_id` |
| FR-12.1–12.6 | Chat-triggered docs, templates, zero-placeholder, separate output dir | Mandatory | ✅ Covered | ✅ Notice + BSA §63 | `docgen.py`, `data/outputs/` |
| FR-13.1–13.3 | Append-only audit log + Ed25519 head checkpoints | Mandatory | ✅ Covered | ✅ Live (DB trigger) | `audit_log`, `verify_audit_log_chain()` |
| FR-14.1–14.3 | Desktop app, local PG, local AI, 100% offline | Mandatory | ✅ Covered | ✅ Loopback web | `127.0.0.1` server (Tauri wrap in Phase 6) |
| FR-15.1–15.12 | Open local model, BOM, rules, dual-signoff anonymiser, eval | Mandatory | ✅ Covered | ⏳ Phase 0/5/6 | `model-eval-and-guardrails.md`, `model_releases` |
| Sec 16 | Perf (100k CDR), Reliability, Bilingual UI, Zero-PII ALL logs | Mandatory | ✅ Covered | ✅ Zero-PII + EN/TA | `logging_utils.py`, PG/llama-server config |
