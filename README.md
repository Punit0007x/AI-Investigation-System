<div align="center">

# AI Investigation Chat & CoWork System

**100% Offline, Bilingual (Tamil & English) Digital Forensics & AI Investigation Workspace**  
*Built by **Team ByteCraft***

[![Offline](https://img.shields.io/badge/Mode-100%25%20Offline%20(127.0.0.1)-0F2C59?style=for-the-badge)](#)
[![Database](https://img.shields.io/badge/PostgreSQL-16%2B%20Append--Only%20Audit-1D4ED8?style=for-the-badge)](#)
[![Local LLM](https://img.shields.io/badge/Local%20LLM-Qwen3--8B%20(Ollama)-0D9488?style=for-the-badge)](#)
[![OCR](https://img.shields.io/badge/Local%20OCR-Tesseract%205%20(eng%2Btam)-15803D?style=for-the-badge)](#)
[![Google Drive](https://img.shields.io/badge/Pitch%20%26%20Demo%20Folder-Google%20Drive-0B6E4F?style=for-the-badge&logo=googledrive&logoColor=white)](https://drive.google.com/drive/folders/1McXvkHZ6kA0aczpyUSuJad4bJmDSnSGi)

<p align="center">
  <strong>Judge Submission Folder (Slides, Docs &amp; Assets):</strong>
  <a href="https://drive.google.com/drive/folders/1McXvkHZ6kA0aczpyUSuJad4bJmDSnSGi">Open on Google Drive →</a>
  &nbsp;·&nbsp;
  <strong>Source Code:</strong>
  <a href="https://github.com/punit0007x/AI-Investigation-System">github.com/punit0007x/AI-Investigation-System</a>
</p>

</div>

---

## Overview

The **AI Investigation Chat & CoWork System** is a self-contained, zero-egress desktop/local web application built for law enforcement **Investigating Officers (IOs)** and **System Administrators**. It ingests telecom and financial records (**CDR, IPDR, CAF, Bank Statements**) and scanned PDFs/images in **strictly read-only mode**, indexes them in a local **PostgreSQL** database, and lets officers investigate in **English, தமிழ் (Tamil), or Tanglish**—without a single byte ever leaving the machine.

Unlike generic cloud chatbots, **counts, rankings, and correlations are never guessed by the AI**: deterministic SQL/Python tools render exact tables in **`< 0.2s`**, while the local LLM (`qwen3:8b`) streams concise explanations backed by **clickable `[E1]` file-and-row citations**.

---

## Live Screenshots

| Sign In & Role Separation | My Cases Workspace |
| :---: | :---: |
| ![Sign In](docs/assets/screenshots/01_login.png) | ![My Cases](docs/assets/screenshots/02_my_cases.png) |

| Step 1: Read-Only Evidence Intake | Step 3: Live AI Chatbot (`ollama:qwen3:8b`) |
| :---: | :---: |
| ![Evidence Files](docs/assets/screenshots/03_evidence_files.png) | ![AI Chatbot](docs/assets/screenshots/04_ai_chatbot_live.png) |

<div align="center">
  <img src="docs/assets/screenshots/05_reports_and_bsa63.png" alt="Step 4: Reports, Notices & BSA §63(4)" width="80%" />
  <br />
  <em>Step 4: Case Reports (Tamil+English PDF/DOCX), Official Notices, Plain-Text Email Drafts & BSA §63(4) Certificate Drafts</em>
</div>

---

## Architecture & Workflow

<div align="center">
  <img src="docs/assets/fig1_workflow_flowchart.png" alt="4-Step Officer Workflow" width="95%" />
</div>

<div align="center">
  <img src="docs/assets/fig2_system_architecture.png" alt="Offline System Architecture" width="95%" />
</div>

---

## Key Features

- **Zero-Egress Offline Security:** Runs strictly on loopback (`127.0.0.1:8765`), with zero external API calls, zero SMTP clients, and zero case data in operational logs (`data/logs/app.log`).
- **Backend-Enforced RBAC (`IO` vs `ADMIN`):** Administrators receive `HTTP 403` on chat, file parsing, OCR, analytics, and document generation. App-only inactivity lock returns `HTTP 423 Locked`.
- **Evidence Integrity & TOCTOU Defense:** Accesses evidence folders via `O_RDONLY`, computes raw-byte **SHA-256** on first scan, and re-verifies SHA-256 at parse/OCR time (halting with `TAMPER_WARNING` on any mismatch).
- **Multi-Format Record Parsers:**
  - **CDR (`CSV`/`XLSX`):** Metadata-header skipping + PostgreSQL `COPY` bulk loading + canonical E.164 normalization (`91XXXXXXXXXX`).
  - **IPDR:** Source/destination/public IPv4/IPv6, ports, session start/end (UTC-normalized from confirmed source timezone), data volume, and NAT details.
  - **CAF (`CSV`/`XLSX`/Native PDF):** Full 11 subscriber fields.
  - **Bank Statements:** Pluggable YAML profiles (`SBI`, `HDFC`, `ICICI`, `Indian Bank/IOB/Canara/Axis`, plus generic fallback) with balance-continuity checks and zero silent row drops (`import_rejections`).
- **Local Tamil + English OCR (`v1.0`):** IO-initiated page-by-page **Tesseract 5 (`eng+tam`)**, separate `"processed extract (OCR)"` storage, and a configurable confidence review gate (`80%`).
- **CGNAT-Aware IP & Cross-Case Correlation:** Tiers IP matches into `STRONG` (IP + port + time), `MEDIUM` (IP + time), and `WEAK_CGNAT_AMBIGUOUS` (IP-only warning). Links common phones, IMEIs, accounts, and IPs across the same IO's cases without sharing chat memory.
- **Instant Tool Cards + Streaming AI & Guardrails:**
  - Verified SQL tables appear in `< 0.2s` via SSE; `qwen3:8b` (`think: false`) streams explanations below.
  - Click any `[E1]` citation pill to open the **Source Record Drawer** (`±3` surrounding rows).
  - Post-verifier blocks ungrounded numbers, blocks unprompted legal statutes, adds the *"Advisory only — Legal Cell verification"* banner when laws are requested, and enforces indicator-only framing.
- **Court-Ready Documents & BSA §63(4) Drafts:** Generates immutable, versioned **Case Reports** (`PDF` via WeasyPrint with Tamil font shaping + `DOCX` with hashes & disclaimer), **Official Notices** (`DOCX`, omitting hashes/disclaimer per FR-4.3), **Email Drafts** (`.TXT`), and pre-filled **BSA 2023 Section 63(4) Schedule Certificate Drafts** (Part A & Part B).
- **Tamper-Evident Audit & Admin Governance:** Append-only SHA-256 hash-chained `audit_log` with PostgreSQL triggers, external **Ed25519** chain-head checkpoints, PII anonymisation preview/export, and `.modelpack` SHA-256 offline updater.

---

## Quick Start (macOS / Linux)

### Prerequisites
- **PostgreSQL 16+** (tested on PostgreSQL 19.0)
- **Python 3.12+**
- **Tesseract 5** with `eng` and `tam` traineddata (`brew install tesseract tesseract-lang` on macOS)
- **WeasyPrint** (`brew install weasyprint` on macOS) for Unicode Tamil+English PDF reports
- **Ollama** (optional for generative explanations; app also works in deterministic Tool-Card Mode without an LLM):
  ```bash
  ollama pull qwen3:8b
  ```

### 1. Clone & Set Up Backend
```bash
git clone git@github.com:punit0007x/AI-Investigation-System.git
cd AI-Investigation-System

python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt
backend/.venv/bin/pip install openpyxl pymupdf pillow cryptography pyyaml docxtpl fpdf2 pypdf
```

### 2. Launch the Application
```bash
./run.sh
```
Open **`http://127.0.0.1:8765`** in your browser!

### Demo Accounts (Seeded Automatically on First Run)
| Role | Username | Password |
| :--- | :--- | :--- |
| **Investigating Officer (IO)** | `io_officer` | `Officer@2026!` |
| **Administrator** | `admin_user` | `Admin@2026!` |

> **Synthetic Test Evidence Included:** `sample_evidence/CR-102-2026` contains synthetic CDR, Bank Statement, IPDR, CAF, and scanned PNG files ready to link and test in 1 click (`Use Sample Folder` → `Scan for Files` → `Import Selected Files`).

---

## Running Automated Tests

```bash
# Phase 1 Vertical Slice E2E
backend/.venv/bin/python backend/tests/test_vertical_slice.py

# Full System E2E (Phases 1–5: OCR, CGNAT, Cross-Case, BSA §63, Ed25519 Audit, Anonymiser, ModelPack)
backend/.venv/bin/python backend/tests/test_full_system.py
```

---

## Documentation & Specifications

- [System Architecture Specification](docs/architecture.md)
- [PostgreSQL 16+ Schema DDL](docs/database/schema.sql)
- [OpenAPI 3.1.0 Contract](docs/api/openapi.yaml)
- [AI Guardrails & Model Evaluation Spec](docs/ai-governance/model-eval-and-guardrails.md)
- [FR-1 to FR-16 Traceability Matrix](docs/fr-traceability-matrix.md)
- [Detailed Project Abstract (Markdown)](docs/project-abstract.md)
- [Humanized Project Abstract (.DOCX)](docs/AI_Investigation_System_Project_Abstract.docx)
- [ByteCraft Startup Pitch Document (.DOCX)](docs/ByteCraft_Startup_Pitch_Document.docx)

---

## Team ByteCraft

| Member | Name | Focus Area |
| :--- | :--- | :--- |
| **Member 1** | **Punit** | AI / LLM Orchestration & Architecture |
| **Member 2** | **Abhishek Sandron** | Backend, PostgreSQL & Forensic Integrity |
| **Member 3** | **Yaswanth Raj D J** | Frontend UI/UX & Bilingual Tamil Experience |
| **Member 4** | **Nishant S R** | Security, OCR Pipeline & Testing |
