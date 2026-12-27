-- ============================================================================
-- AI Investigation Chat & CoWork System — PostgreSQL 16+ Database Schema
-- ============================================================================
-- Scope: Local, offline, single-machine PostgreSQL instance (FR-11.1, FR-14.1)
-- Covers: FR-1 through FR-15 + Section 16 NFRs (including OCR v1.0 FR-6.1-6.5)
--
-- Security Design:
--   * Run DDL as database owner / `app_migrator`.
--   * Backend daemon connects as `app_runtime`:
--       - INSERT/SELECT ONLY on `audit_log` (NO UPDATE, DELETE, TRUNCATE).
--       - Trigger-enforced append-only + SHA-256 hash chain on `audit_log`.
--   * Strict case ownership and memory isolation enforced by `case_id` & `owner_user_id`.
--   * Cross-case matching accesses ONLY `case_entities` scoped to same IO (`owner_user_id`).
-- ============================================================================

BEGIN;

-- Extensions
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
-- Optional for local RAG over narrations/OCR extracts if bundled in PostgreSQL:
-- CREATE EXTENSION IF NOT EXISTS vector;

-- ============================================================================
-- 0. DATABASE ROLES (idempotent creation)
-- ============================================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_runtime') THEN
        CREATE ROLE app_runtime NOINHERIT LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_audit_reader') THEN
        CREATE ROLE app_audit_reader NOINHERIT NOLOGIN;
    END IF;
END
$$;

-- ============================================================================
-- 1. ENUM TYPES
-- ============================================================================
CREATE TYPE user_role AS ENUM ('IO', 'ADMIN');
CREATE TYPE app_language AS ENUM ('en', 'ta', 'mixed');
CREATE TYPE session_state AS ENUM ('ACTIVE', 'LOCKED', 'LOGGED_OUT');

CREATE TYPE case_status AS ENUM ('ACTIVE', 'CLOSED', 'ARCHIVED');

CREATE TYPE file_format AS ENUM (
    'CSV',
    'TSV',
    'XLSX',
    'XLS',
    'PDF_NATIVE',
    'PDF_SCANNED',
    'PDF_MIXED',
    'IMAGE',
    'TEXT',
    'UNSUPPORTED'
);

CREATE TYPE record_type AS ENUM (
    'CDR',
    'IPDR',
    'CAF',
    'BANK_STATEMENT',
    'OTHER',
    'UNSUPPORTED'
);

CREATE TYPE file_status AS ENUM (
    'READY',
    'NEEDS_OCR',
    'UNSUPPORTED',
    'UNREADABLE',
    'PARSING',
    'PARSED',
    'PARTIAL_ERROR',
    'OCR_IN_PROGRESS',
    'OCR_PENDING_REVIEW',
    'OCR_APPROVED',
    'TAMPER_WARNING',
    'SKIPPED'
);

CREATE TYPE job_type AS ENUM (
    'FOLDER_SCAN',
    'PARSE_FILE',
    'OCR_FILE',
    'DOC_GENERATE',
    'ANON_EXPORT'
);

CREATE TYPE job_status AS ENUM (
    'QUEUED',
    'IN_PROGRESS',
    'PAUSED',
    'COMPLETED',
    'COMPLETED_WITH_WARNINGS',
    'FAILED',
    'CANCELLED'
);

CREATE TYPE ocr_review_status AS ENUM (
    'AUTO_OK',
    'FLAGGED',
    'APPROVED',
    'EDITED'
);

CREATE TYPE entity_type AS ENUM (
    'PHONE',
    'IMEI',
    'IMSI',
    'BANK_ACCOUNT',
    'UPI_ID',
    'IP_ADDRESS',
    'NAME',
    'ID_NUMBER'
);

CREATE TYPE doc_category AS ENUM (
    'REPORT',
    'LETTER_TELECOM',
    'LETTER_BANK',
    'EMAIL_DRAFT',
    'BSA_63_CERTIFICATE_DRAFT'
);

CREATE TYPE ip_match_tier AS ENUM (
    'STRONG',                 -- public_ip + source_port + overlapping time window
    'MEDIUM',                 -- public_ip + overlapping time window (no port)
    'WEAK_CGNAT_AMBIGUOUS'    -- public_ip only (high CGNAT false-positive risk)
);

CREATE TYPE workflow_status AS ENUM (
    'RUNNING',
    'AWAITING_IO_APPROVAL',
    'APPROVED',
    'DISMISSED',
    'FAILED'
);

CREATE TYPE doc_format AS ENUM (
    'PDF',
    'DOCX',
    'TXT'
);

CREATE TYPE chat_role AS ENUM ('user', 'assistant', 'system');

CREATE TYPE audit_event_type AS ENUM (
    'LOGIN_SUCCESS',
    'LOGIN_FAILURE',
    'LOGOUT',
    'SESSION_LOCK',
    'SESSION_UNLOCK',
    'CASE_CREATE',
    'CASE_ACCESS',
    'CASE_STATUS_CHANGE',
    'FOLDER_ASSIGN',
    'FILE_SCAN',
    'FILE_TYPE_OVERRIDE',
    'FILE_INTEGRITY_MISMATCH',
    'PARSE_START',
    'PARSE_COMPLETE',
    'PARSE_FAILED',
    'JOB_RESUMED',
    'OCR_RUN_START',
    'OCR_RUN_COMPLETE',
    'OCR_FIELD_REVIEW',
    'ANALYSIS_QUERY',
    'CROSS_CASE_LINK_VIEW',
    'CHAT_SESSION_START',
    'TEMPLATE_UPLOAD',
    'DOC_GENERATE',
    'DOC_EXPORT',
    'AUDIT_VIEW',
    'AUDIT_EXPORT',
    'USER_CREATE',
    'USER_UPDATE',
    'USER_DISABLE',
    'PASSWORD_RESET',
    'SETTING_UPDATE',
    'ANON_PREVIEW_RAW_VIEW',
    'ANON_EXPORT_PREVIEW',
    'ANON_EXPORT_DOWNLOAD',
    'AUDIT_CHECKPOINT_SIGNED',
    'AUDIT_CHECKPOINT_EXPORTED',
    'WORKFLOW_RUN',
    'WORKFLOW_APPROVED',
    'BSA63_DRAFT_GENERATE',
    'MODEL_INSTALL',
    'MODEL_ACTIVATE',
    'MODEL_ROLLBACK'
);

-- ============================================================================
-- 2. SYSTEM SETTINGS (FR-1.4, FR-6.4, FR-8.3-8.5)
-- ============================================================================
CREATE TABLE system_settings (
    key             TEXT PRIMARY KEY,
    value_json      JSONB NOT NULL,
    description     TEXT NOT NULL,
    updated_by      UUID,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================================
-- 3. AUTHENTICATION & ACCESS CONTROL (FR-1.1 - FR-1.4)
-- ============================================================================
CREATE TABLE users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username            TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    password_hash       TEXT NOT NULL, -- argon2id or bcrypt (cost >= 12)
    role                user_role NOT NULL,
    preferred_lang      app_language NOT NULL DEFAULT 'en',
    lock_timeout_min    INTEGER NOT NULL DEFAULT 30 CHECK (lock_timeout_min BETWEEN 1 AND 480),
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    failed_attempts     INTEGER NOT NULL DEFAULT 0,
    locked_until        TIMESTAMPTZ,
    created_by          UUID REFERENCES users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at       TIMESTAMPTZ,
    CONSTRAINT uq_users_username_ci UNIQUE (username)
);

CREATE UNIQUE INDEX uq_users_username_lower ON users (lower(username));

ALTER TABLE system_settings
    ADD CONSTRAINT fk_system_settings_updated_by
    FOREIGN KEY (updated_by) REFERENCES users(id);

-- Active sessions are keyed by SHA-256 hash of bearer token (never raw token stored)
CREATE TABLE auth_sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id),
    token_hash          CHAR(64) NOT NULL UNIQUE,
    state               session_state NOT NULL DEFAULT 'ACTIVE',
    computer_name       TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at           TIMESTAMPTZ,
    ended_at            TIMESTAMPTZ
);

CREATE INDEX idx_auth_sessions_user_active
    ON auth_sessions (user_id, state) WHERE ended_at IS NULL;

-- ============================================================================
-- 4. LOCAL AI MODEL RELEASES (FR-15.1 - FR-15.12)
-- ============================================================================
CREATE TABLE model_releases (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                TEXT NOT NULL,
    version             TEXT NOT NULL,
    base_model          TEXT NOT NULL,
    license             TEXT NOT NULL,
    quantization        TEXT,
    sha256_bundle       CHAR(64) NOT NULL,
    file_hashes_json    JSONB NOT NULL,      -- map of relative file path -> sha256
    manifest_json       JSONB NOT NULL,      -- BOM, prompts version, eval summary, hardware spec
    storage_rel_path    TEXT NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT FALSE,
    installed_by        UUID REFERENCES users(id),
    installed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_verified_at    TIMESTAMPTZ,
    CONSTRAINT uq_model_name_version UNIQUE (name, version)
);

-- Guarantee at most ONE active model release at any time
CREATE UNIQUE INDEX uq_model_releases_single_active
    ON model_releases (is_active) WHERE is_active = TRUE;

-- ============================================================================
-- 5. CASE MANAGEMENT (FR-2.1 - FR-2.4)
-- ============================================================================
CREATE TABLE cases (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id           UUID NOT NULL REFERENCES users(id),
    crime_number            TEXT NOT NULL,
    incident_date           DATE NOT NULL,
    station                 TEXT NOT NULL,
    district                TEXT NOT NULL,
    description             TEXT NOT NULL,
    -- FR-2.2: Exactly one manually selected folder per case (canonical absolute path)
    evidence_folder_path    TEXT UNIQUE,
    evidence_drive_label    TEXT,
    status                  case_status NOT NULL DEFAULT 'ACTIVE',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_owner_crime_number UNIQUE (owner_user_id, crime_number)
);

CREATE INDEX idx_cases_owner_activity
    ON cases (owner_user_id, last_activity_at DESC);

-- ============================================================================
-- 6. FOLDER SCANNING, INVENTORY & EVIDENCE INTEGRITY (FR-3, FR-4.1-4.2)
-- ============================================================================
CREATE TABLE case_files (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id                 UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    rel_path                TEXT NOT NULL,       -- relative to cases.evidence_folder_path
    file_name               TEXT NOT NULL,
    extension               TEXT,
    mime_type               TEXT,
    size_bytes              BIGINT NOT NULL CHECK (size_bytes >= 0),
    -- FR-4.1: SHA-256 of raw bytes computed on FIRST read before any processing
    sha256_raw              CHAR(64) NOT NULL,
    last_verified_sha256    CHAR(64),
    last_verified_at        TIMESTAMPTZ,
    -- TOCTOU protection: re-verified during parse and OCR reads
    hash_verified_at_parse  BOOLEAN NOT NULL DEFAULT FALSE,
    hash_verified_at_ocr    BOOLEAN NOT NULL DEFAULT FALSE,
    first_read_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    source_mtime_snapshot   TIMESTAMPTZ,
    -- Timezone normalization at import (e.g., 'Asia/Kolkata', 'UTC')
    source_timezone         TEXT NOT NULL DEFAULT 'Asia/Kolkata',
    tz_assumed_flag         BOOLEAN NOT NULL DEFAULT TRUE,
    detected_format         file_format NOT NULL,
    detected_record_type    record_type NOT NULL DEFAULT 'OTHER',
    detection_confidence    NUMERIC(5,4) CHECK (detection_confidence BETWEEN 0 AND 1),
    user_override_type      record_type,         -- FR-3.4: IO correction
    effective_record_type   record_type GENERATED ALWAYS AS (
                                COALESCE(user_override_type, detected_record_type)
                            ) STORED,
    page_count              INTEGER CHECK (page_count IS NULL OR page_count >= 0),
    detected_encoding       TEXT,
    header_row_no           INTEGER CHECK (header_row_no IS NULL OR header_row_no >= 1),
    source_metadata_json    JSONB,               -- metadata lines above CDR/bank headers (FR-5.1)
    status                  file_status NOT NULL DEFAULT 'READY',
    skip_reason             TEXT,                -- FR-3.5: reason when unsupported/unreadable
    rows_read               INTEGER NOT NULL DEFAULT 0,
    rows_accepted           INTEGER NOT NULL DEFAULT 0,
    rows_rejected           INTEGER NOT NULL DEFAULT 0,
    warnings_json           JSONB NOT NULL DEFAULT '[]'::jsonb,
    parsed_at               TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_case_file_rel_path UNIQUE (case_id, rel_path)
);

CREATE INDEX idx_case_files_case_status ON case_files (case_id, status);
CREATE INDEX idx_case_files_sha256 ON case_files (sha256_raw);

-- ============================================================================
-- 7. RESUMABLE JOB QUEUE & CHECKPOINTING (Section 16 Reliability)
-- ============================================================================
CREATE TABLE import_jobs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    requested_by        UUID NOT NULL REFERENCES users(id),
    job_type            job_type NOT NULL,
    status              job_status NOT NULL DEFAULT 'QUEUED',
    total_items         INTEGER NOT NULL DEFAULT 0,
    completed_items     INTEGER NOT NULL DEFAULT 0,
    failed_items        INTEGER NOT NULL DEFAULT 0,
    params_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_summary       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_import_jobs_status
    ON import_jobs (status, created_at) WHERE status IN ('QUEUED', 'IN_PROGRESS', 'PAUSED');
CREATE INDEX idx_import_jobs_case ON import_jobs (case_id, created_at DESC);

CREATE TABLE job_items (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id              UUID NOT NULL REFERENCES import_jobs(id) ON DELETE CASCADE,
    case_file_id        UUID REFERENCES case_files(id) ON DELETE CASCADE,
    status              job_status NOT NULL DEFAULT 'QUEUED',
    -- Last committed row_no (for parsing) or page_no (for OCR) to enable crash resume
    checkpoint_offset   BIGINT NOT NULL DEFAULT 0,
    total_units         BIGINT,
    rows_read           INTEGER NOT NULL DEFAULT 0,
    rows_accepted       INTEGER NOT NULL DEFAULT 0,
    rows_rejected       INTEGER NOT NULL DEFAULT 0,
    warnings_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_message       TEXT,
    attempts            INTEGER NOT NULL DEFAULT 0,
    locked_by_pid       TEXT,
    heartbeat_at        TIMESTAMPTZ,
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_job_items_claimable
    ON job_items (status, job_id) WHERE status IN ('QUEUED', 'PAUSED');
CREATE INDEX idx_job_items_file ON job_items (case_file_id);

-- ============================================================================
-- 8. STRUCTURED RECORD TABLES (FR-5.1 - FR-5.6)
-- ============================================================================

-- FR-5.1: Call Detail Records (CDR) — sized for 100k+ rows/file via COPY ingest
CREATE TABLE cdr_records (
    id                  BIGSERIAL PRIMARY KEY,
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    source_row_no       INTEGER NOT NULL CHECK (source_row_no >= 1),
    calling_number      TEXT,
    -- Canonical E.164 digits WITHOUT '+' (e.g. Indian mobile: 919876543210)
    calling_norm        TEXT CHECK (calling_norm IS NULL OR calling_norm ~ '^[0-9]{7,15}$'),
    called_number       TEXT,
    called_norm         TEXT CHECK (called_norm IS NULL OR called_norm ~ '^[0-9]{7,15}$'),
    raw_ts_text         TEXT,                -- exact timestamp string from source file
    call_ts             TIMESTAMPTZ,         -- normalized UTC using case_files.source_timezone
    duration_sec        INTEGER CHECK (duration_sec IS NULL OR duration_sec >= 0),
    call_type           TEXT,                -- IN, OUT, SMS_IN, SMS_OUT, FORWARD, etc.
    is_forwarded        BOOLEAN NOT NULL DEFAULT FALSE,
    imei                TEXT,
    imsi                TEXT,
    cell_id             TEXT,
    tower_location      TEXT,
    raw_row_json        JSONB NOT NULL,      -- exact source row snapshot (FR-5.5)
    CONSTRAINT uq_cdr_file_row UNIQUE (case_file_id, source_row_no)
);

CREATE INDEX idx_cdr_case_calling_ts ON cdr_records (case_id, calling_norm, call_ts);
CREATE INDEX idx_cdr_case_called_ts  ON cdr_records (case_id, called_norm, call_ts);
CREATE INDEX idx_cdr_case_imei       ON cdr_records (case_id, imei) WHERE imei IS NOT NULL;
CREATE INDEX idx_cdr_case_imsi       ON cdr_records (case_id, imsi) WHERE imsi IS NOT NULL;
CREATE INDEX idx_cdr_case_ts         ON cdr_records (case_id, call_ts);
CREATE INDEX idx_cdr_case_cell       ON cdr_records (case_id, cell_id) WHERE cell_id IS NOT NULL;

-- FR-5.2: Internet Protocol Detail Records (IPDR)
CREATE TABLE ipdr_records (
    id                  BIGSERIAL PRIMARY KEY,
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    source_row_no       INTEGER NOT NULL CHECK (source_row_no >= 1),
    subscriber_num      TEXT,
    subscriber_norm     TEXT CHECK (subscriber_norm IS NULL OR subscriber_norm ~ '^[0-9]{7,15}$'),
    source_ip           INET,
    dest_ip             INET,
    source_port         INTEGER CHECK (source_port IS NULL OR source_port BETWEEN 0 AND 65535),
    dest_port           INTEGER CHECK (dest_port IS NULL OR dest_port BETWEEN 0 AND 65535),
    raw_session_start   TEXT,                -- verbatim start timestamp string
    raw_session_end     TEXT,                -- verbatim end timestamp string
    session_start       TIMESTAMPTZ,         -- normalized UTC using case_files.source_timezone
    session_end         TIMESTAMPTZ,         -- normalized UTC using case_files.source_timezone
    data_volume_bytes   BIGINT CHECK (data_volume_bytes IS NULL OR data_volume_bytes >= 0),
    public_ip           INET,
    nat_details         TEXT,
    raw_row_json        JSONB NOT NULL,
    CONSTRAINT uq_ipdr_file_row UNIQUE (case_file_id, source_row_no)
);

CREATE INDEX idx_ipdr_case_src_ip     ON ipdr_records (case_id, source_ip);
CREATE INDEX idx_ipdr_case_dst_ip     ON ipdr_records (case_id, dest_ip);
CREATE INDEX idx_ipdr_case_public_ip  ON ipdr_records (case_id, public_ip) WHERE public_ip IS NOT NULL;
CREATE INDEX idx_ipdr_case_sub_ts     ON ipdr_records (case_id, subscriber_norm, session_start);
CREATE INDEX idx_ipdr_case_session    ON ipdr_records (case_id, session_start, session_end);

-- FR-5.3: Customer Application Form (CAF)
CREATE TABLE caf_records (
    id                  BIGSERIAL PRIMARY KEY,
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    source_row_no       INTEGER,
    source_page_no      INTEGER,
    phone_number        TEXT,
    phone_norm          TEXT CHECK (phone_norm IS NULL OR phone_norm ~ '^[0-9]{7,15}$'),
    name                TEXT,
    father_spouse_name  TEXT,
    dob                 DATE,
    address             TEXT,
    id_type             TEXT,
    id_number           TEXT,
    sim_iccid           TEXT,
    imei_at_activation  TEXT,
    activation_date     DATE,
    operator            TEXT,
    circle              TEXT,
    is_ocr              BOOLEAN NOT NULL DEFAULT FALSE,
    ocr_confidence      NUMERIC(5,2) CHECK (ocr_confidence IS NULL OR ocr_confidence BETWEEN 0 AND 100),
    ocr_review_ok       BOOLEAN NOT NULL DEFAULT TRUE, -- false when flagged (FR-6.4)
    raw_row_json        JSONB NOT NULL,
    CONSTRAINT chk_caf_provenance CHECK (source_row_no IS NOT NULL OR source_page_no IS NOT NULL)
);

CREATE INDEX idx_caf_case_phone  ON caf_records (case_id, phone_norm);
CREATE INDEX idx_caf_case_imei   ON caf_records (case_id, imei_at_activation) WHERE imei_at_activation IS NOT NULL;
CREATE INDEX idx_caf_case_idnum  ON caf_records (case_id, id_number) WHERE id_number IS NOT NULL;
CREATE INDEX idx_caf_name_trgm   ON caf_records USING gin (name gin_trgm_ops);

-- FR-5.4: Bank Statements
CREATE TABLE bank_transactions (
    id                  BIGSERIAL PRIMARY KEY,
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    source_row_no       INTEGER,
    source_page_no      INTEGER,
    bank_name           TEXT,
    bank_profile        TEXT,                -- e.g., SBI_PDF_V1, HDFC_XLSX_V1, GENERIC
    account_number      TEXT,
    account_norm        TEXT,
    txn_date            DATE,
    raw_txn_ts          TEXT,                -- verbatim timestamp/date string from source
    txn_ts              TIMESTAMPTZ,         -- normalized UTC when time present (for FR-8.3)
    narration           TEXT,
    debit               NUMERIC(18,2) CHECK (debit IS NULL OR debit >= 0),
    credit              NUMERIC(18,2) CHECK (credit IS NULL OR credit >= 0),
    balance             NUMERIC(18,2),
    mode                TEXT,                -- UPI, NEFT, IMPS, RTGS, ATM, POS, CASH, CHEQUE
    counterparty        TEXT,
    upi_ref_number      TEXT,
    is_ocr              BOOLEAN NOT NULL DEFAULT FALSE,
    ocr_confidence      NUMERIC(5,2) CHECK (ocr_confidence IS NULL OR ocr_confidence BETWEEN 0 AND 100),
    ocr_review_ok       BOOLEAN NOT NULL DEFAULT TRUE,
    raw_row_json        JSONB NOT NULL,
    CONSTRAINT chk_bank_provenance CHECK (source_row_no IS NOT NULL OR source_page_no IS NOT NULL)
);

CREATE INDEX idx_bank_case_date    ON bank_transactions (case_id, txn_date);
CREATE INDEX idx_bank_case_ts      ON bank_transactions (case_id, txn_ts) WHERE txn_ts IS NOT NULL;
CREATE INDEX idx_bank_case_acct    ON bank_transactions (case_id, account_norm);
CREATE INDEX idx_bank_case_upi_ref ON bank_transactions (case_id, upi_ref_number) WHERE upi_ref_number IS NOT NULL;
CREATE INDEX idx_bank_narr_trgm    ON bank_transactions USING gin (narration gin_trgm_ops);

-- FR-5.6: Rejected Rows (never silently discarded)
CREATE TABLE import_rejections (
    id                  BIGSERIAL PRIMARY KEY,
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    source_row_no       INTEGER,
    source_page_no      INTEGER,
    raw_content         TEXT NOT NULL,
    rejection_reason    TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_rejections_file ON import_rejections (case_file_id, source_row_no);

-- ============================================================================
-- 9. LOCAL OCR MODULE — v1.0 (Tesseract eng+tam) (FR-6.1 - FR-6.5)
-- ============================================================================
CREATE TABLE ocr_pages (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    page_no             INTEGER NOT NULL CHECK (page_no >= 1),
    engine_name         TEXT NOT NULL DEFAULT 'tesseract-5',
    languages_used      TEXT NOT NULL DEFAULT 'eng+tam',
    page_confidence     NUMERIC(5,2) NOT NULL CHECK (page_confidence BETWEEN 0 AND 100),
    extracted_text      TEXT NOT NULL,
    -- FR-6.3: Separate managed extract labelled explicitly
    output_label        TEXT NOT NULL DEFAULT 'processed extract (OCR)',
    extract_rel_path    TEXT,                -- relative path inside system-managed output root
    needs_review        BOOLEAN NOT NULL DEFAULT FALSE,
    processed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_ocr_file_page UNIQUE (case_file_id, page_no)
);

CREATE INDEX idx_ocr_pages_case_review
    ON ocr_pages (case_id, needs_review) WHERE needs_review = TRUE;

CREATE TABLE ocr_fields (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ocr_page_id         UUID NOT NULL REFERENCES ocr_pages(id) ON DELETE CASCADE,
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    field_name          TEXT NOT NULL,
    raw_value           TEXT NOT NULL,
    verified_value      TEXT,
    effective_value     TEXT GENERATED ALWAYS AS (
                            COALESCE(verified_value, raw_value)
                        ) STORED,
    confidence          NUMERIC(5,2) NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    bbox_json           JSONB,               -- [x0, y0, x1, y1] for side-by-side crop preview
    review_status       ocr_review_status NOT NULL DEFAULT 'AUTO_OK',
    reviewed_by         UUID REFERENCES users(id),
    reviewed_at         TIMESTAMPTZ,
    review_note         TEXT
);

CREATE INDEX idx_ocr_fields_flagged
    ON ocr_fields (case_id, review_status) WHERE review_status = 'FLAGGED';

-- Generic text chunks for native PDFs / OTHER / approved OCR pages (local search)
CREATE TABLE document_chunks (
    id                  BIGSERIAL PRIMARY KEY,
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    source_page_no      INTEGER,
    source_row_no       INTEGER,
    chunk_index         INTEGER NOT NULL,
    content_text        TEXT NOT NULL,
    is_ocr              BOOLEAN NOT NULL DEFAULT FALSE,
    ocr_confidence      NUMERIC(5,2) CHECK (ocr_confidence IS NULL OR ocr_confidence BETWEEN 0 AND 100),
    ocr_review_ok       BOOLEAN NOT NULL DEFAULT TRUE,
    search_tsv          TSVECTOR GENERATED ALWAYS AS (to_tsvector('simple', content_text)) STORED,
    -- Optional vector column when pgvector is enabled:
    -- embedding        vector(1024),
    CONSTRAINT uq_doc_chunk UNIQUE (case_file_id, chunk_index)
);

CREATE INDEX idx_doc_chunks_case ON document_chunks (case_id);
CREATE INDEX idx_doc_chunks_tsv  ON document_chunks USING gin (search_tsv);

-- ============================================================================
-- 10. CROSS-CASE ENTITY LINK INDEX (FR-2.4)
-- ============================================================================
-- Strictly scoped to `owner_user_id`. NO chat history ever enters this table.
CREATE TABLE case_entities (
    id                  BIGSERIAL PRIMARY KEY,
    owner_user_id       UUID NOT NULL REFERENCES users(id),
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_file_id        UUID NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
    source_table        TEXT NOT NULL,       -- cdr_records, ipdr_records, caf_records, bank_transactions, ocr_fields
    source_record_id    BIGINT,
    source_row_no       INTEGER,
    source_page_no      INTEGER,
    entity_type         entity_type NOT NULL,
    normalized_value    TEXT NOT NULL,
    display_value       TEXT NOT NULL,
    role_hint           TEXT,                -- e.g., calling_party, subscriber, counterparty, src_ip
    is_ocr              BOOLEAN NOT NULL DEFAULT FALSE,
    ocr_confidence      NUMERIC(5,2),
    ocr_review_ok       BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE INDEX idx_case_entities_lookup
    ON case_entities (owner_user_id, entity_type, normalized_value)
    WHERE ocr_review_ok = TRUE;
CREATE INDEX idx_case_entities_case
    ON case_entities (case_id, entity_type, normalized_value);
CREATE INDEX idx_case_entities_name_trgm
    ON case_entities USING gin (normalized_value gin_trgm_ops)
    WHERE entity_type = 'NAME';

-- ============================================================================
-- 11. CHAT HISTORY & ISOLATED PER-CASE MEMORY (FR-7, FR-11.1 - FR-11.3)
-- ============================================================================
CREATE TABLE chat_sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    owner_user_id       UUID NOT NULL REFERENCES users(id),
    title               TEXT,
    model_release_id    UUID REFERENCES model_releases(id),
    model_version_snap  TEXT NOT NULL,       -- FR-15.9 immutable snapshot
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_message_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_chat_sessions_case
    ON chat_sessions (case_id, last_message_at DESC);

CREATE TABLE chat_messages (
    id                      BIGSERIAL PRIMARY KEY,
    session_id              UUID NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
    -- Redundant case_id enforces strict partition/isolation at query & constraint level
    case_id                 UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    role                    chat_role NOT NULL,
    content_text            TEXT NOT NULL,
    detected_language       app_language,
    intent                  TEXT,            -- data_qa, analysis, next_steps, legal_request, doc_gen
    legal_requested         BOOLEAN NOT NULL DEFAULT FALSE,
    legal_advisory_applied  BOOLEAN NOT NULL DEFAULT FALSE, -- FR-10.2
    ocr_source_used         BOOLEAN NOT NULL DEFAULT FALSE, -- FR-6.5
    min_ocr_confidence      NUMERIC(5,2),
    refusal_triggered       BOOLEAN NOT NULL DEFAULT FALSE, -- FR-7.4
    citations_json          JSONB NOT NULL DEFAULT '[]'::jsonb,
    cross_case_refs_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- Tool-card-first rendering: UI displays exact tables/roles from tool_cards_json
    tool_cards_json         JSONB NOT NULL DEFAULT '[]'::jsonb,
    executed_params_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    tool_calls_json         JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_version_snap      TEXT,
    token_count             INTEGER,
    latency_ms              INTEGER,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_chat_messages_session ON chat_messages (session_id, id ASC);
CREATE INDEX idx_chat_messages_case    ON chat_messages (case_id, id ASC);

-- FR-11.2: Stored rolling summaries per case (never shared across cases)
CREATE TABLE case_memory_summaries (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    session_id          UUID NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
    upto_message_id     BIGINT NOT NULL REFERENCES chat_messages(id) ON DELETE CASCADE,
    summary_text        TEXT NOT NULL,
    key_entities_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    token_count         INTEGER,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_memory_summaries_case_session
    ON case_memory_summaries (case_id, session_id, upto_message_id DESC);

-- ============================================================================
-- 12. DOCUMENT TEMPLATES & VERSIONED OUTPUTS (FR-4.3-4.4, FR-12.1-12.6)
-- ============================================================================
CREATE TABLE document_templates (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id       UUID NOT NULL REFERENCES users(id),
    name                TEXT NOT NULL,
    doc_category        doc_category NOT NULL,
    file_ext            TEXT NOT NULL,       -- docx, txt, html
    storage_rel_path    TEXT NOT NULL,       -- inside managed templates dir
    sha256              CHAR(64) NOT NULL,
    required_vars_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    optional_vars_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    language_hint       app_language NOT NULL DEFAULT 'en',
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_templates_owner_cat
    ON document_templates (owner_user_id, doc_category) WHERE is_active = TRUE;

CREATE TABLE generated_documents (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- FR-4.4: regenerations share doc_group_id and increment version_num
    doc_group_id                UUID NOT NULL DEFAULT gen_random_uuid(),
    version_num                 INTEGER NOT NULL DEFAULT 1 CHECK (version_num >= 1),
    case_id                     UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    template_id                 UUID REFERENCES document_templates(id),
    doc_category                doc_category NOT NULL,
    title                       TEXT NOT NULL,
    format                      doc_format NOT NULL,
    -- FR-12.6: strictly inside managed outputs folder, NEVER inside evidence folder
    storage_rel_path            TEXT NOT NULL UNIQUE,
    sha256                      CHAR(64) NOT NULL,
    -- FR-4.3 & BSA §63(4) flags enforced at write time:
    --   REPORT                   -> include_hashes=true,  include_disclaimer=true
    --   BSA_63_CERTIFICATE_DRAFT -> include_hashes=true,  include_disclaimer=false (statutory draft)
    --   LETTER_* / EMAIL_DRAFT   -> include_hashes=false, include_disclaimer=false
    includes_source_hashes      BOOLEAN NOT NULL,
    includes_disclaimer         BOOLEAN NOT NULL,
    source_files_manifest_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    supplied_fields_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
    generated_by                UUID NOT NULL REFERENCES users(id),
    model_release_id            UUID REFERENCES model_releases(id),
    model_version_snap          TEXT NOT NULL,       -- FR-15.9
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_doc_group_version UNIQUE (doc_group_id, version_num),
    CONSTRAINT chk_email_plain_text CHECK (
        doc_category <> 'EMAIL_DRAFT' OR format = 'TXT'
    ),
    CONSTRAINT chk_fr_4_3_report_metadata CHECK (
        (doc_category = 'REPORT' AND includes_source_hashes = TRUE AND includes_disclaimer = TRUE)
        OR
        (doc_category = 'BSA_63_CERTIFICATE_DRAFT' AND includes_source_hashes = TRUE AND includes_disclaimer = FALSE)
        OR
        (doc_category IN ('LETTER_TELECOM', 'LETTER_BANK', 'EMAIL_DRAFT') AND includes_source_hashes = FALSE AND includes_disclaimer = FALSE)
    )
);

CREATE INDEX idx_generated_docs_case
    ON generated_documents (case_id, created_at DESC);

-- BSA 2023 Section 63(4) Schedule Certificate Drafts (Part A + Part B)
-- Upheld in Pune Bar Association v. Union of India (2026 SCC OnLine SC 1297)
CREATE TABLE bsa63_certificates (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id                     UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    generated_document_id       UUID REFERENCES generated_documents(id),
    part_a_custodian_name       TEXT NOT NULL,
    part_a_designation          TEXT,
    part_a_device_details_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    part_b_expert_name          TEXT,                -- may be independent qualified expert or §79A lab
    part_b_expert_qualification TEXT,
    files_manifest_json         JSONB NOT NULL,      -- [{file_id, file_name, size_bytes, sha256_raw, hash_verified}]
    hash_algorithm              TEXT NOT NULL DEFAULT 'SHA-256',
    legal_cell_format_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    status                      TEXT NOT NULL DEFAULT 'DRAFT', -- DRAFT only; signed externally
    created_by                  UUID NOT NULL REFERENCES users(id),
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_bsa63_case ON bsa63_certificates (case_id, created_at DESC);

-- Bounded Multi-Step Workflows (e.g., profile_suspect, trace_bank_trail)
-- Never auto-parses, auto-links, or issues anything; pauses for IO approval.
CREATE TABLE workflow_runs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id             UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    owner_user_id       UUID NOT NULL REFERENCES users(id),
    workflow_name       TEXT NOT NULL,
    input_params_json   JSONB NOT NULL,
    steps_output_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    draft_actions_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    status              workflow_status NOT NULL DEFAULT 'RUNNING',
    approved_by         UUID REFERENCES users(id),
    approved_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_workflow_runs_case ON workflow_runs (case_id, created_at DESC);

-- ============================================================================
-- 13. ADMIN ANONYMISED EXPORT LOG (FR-15.6)
-- ============================================================================
CREATE TABLE anonymised_exports (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id                 UUID REFERENCES cases(id),
    exported_by             UUID NOT NULL REFERENCES users(id),
    bundle_sha256           CHAR(64) NOT NULL,
    redaction_counts        JSONB NOT NULL DEFAULT '{}'::jsonb,
    pii_check_passed        BOOLEAN NOT NULL CHECK (pii_check_passed = TRUE),
    -- Audit visibility: records when Admin viewed raw text during review
    admin_raw_viewed_at     TIMESTAMPTZ,
    admin_signoff_at        TIMESTAMPTZ NOT NULL,
    -- Optional dual sign-off (recommended policy: IO + Admin confirm before export)
    io_signoff_by           UUID REFERENCES users(id),
    io_signoff_at           TIMESTAMPTZ,
    residual_risk_note      TEXT NOT NULL DEFAULT 'Manual review required for free-text PII, especially Tamil text.',
    storage_rel_path        TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================================
-- 14. APPEND-ONLY, HASH-CHAINED AUDIT TRAIL (FR-13.1 - FR-13.3, FR-15.9)
-- ============================================================================
CREATE TABLE audit_log (
    id                  BIGSERIAL PRIMARY KEY,
    event_time          TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id             UUID REFERENCES users(id),
    username_snapshot   TEXT NOT NULL,
    role_snapshot       TEXT NOT NULL,
    computer_name       TEXT NOT NULL,
    event_type          audit_event_type NOT NULL,
    case_id             UUID,                -- intentionally no FK cascade so logs survive
    source_file_ref     TEXT,                -- file name + SHA-256 snapshot where relevant
    model_version       TEXT,                -- mandatory for chat sessions & generated docs (FR-15.9)
    details_json        JSONB NOT NULL DEFAULT '{}'::jsonb, -- non-sensitive metadata only
    prev_entry_hash     CHAR(64) NOT NULL,
    entry_hash          CHAR(64) NOT NULL
);

CREATE INDEX idx_audit_log_time  ON audit_log (event_time DESC);
CREATE INDEX idx_audit_log_user  ON audit_log (user_id, event_time DESC);
CREATE INDEX idx_audit_log_event ON audit_log (event_type, event_time DESC);
CREATE INDEX idx_audit_log_case  ON audit_log (case_id) WHERE case_id IS NOT NULL;

-- Genesis hash helper + advisory-locked chain computation trigger
CREATE OR REPLACE FUNCTION fn_audit_log_before_insert()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    v_prev_hash CHAR(64);
    v_payload   TEXT;
BEGIN
    -- Serialize chain appends to prevent fork races
    PERFORM pg_advisory_xact_lock(7744112201);

    SELECT entry_hash
      INTO v_prev_hash
      FROM audit_log
     ORDER BY id DESC
     LIMIT 1;

    IF v_prev_hash IS NULL THEN
        v_prev_hash := repeat('0', 64);
    END IF;

    NEW.prev_entry_hash := v_prev_hash;
    v_payload := concat_ws('|',
        v_prev_hash,
        to_char(NEW.event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        COALESCE(NEW.user_id::text, ''),
        NEW.username_snapshot,
        NEW.role_snapshot,
        NEW.computer_name,
        NEW.event_type::text,
        COALESCE(NEW.case_id::text, ''),
        COALESCE(NEW.source_file_ref, ''),
        COALESCE(NEW.model_version, ''),
        NEW.details_json::text
    );
    NEW.entry_hash := encode(digest(convert_to(v_payload, 'UTF8'), 'sha256'), 'hex');
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_log_hash_chain
    BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log_before_insert();

-- Hard block UPDATE / DELETE / TRUNCATE for ALL roles (FR-13.2)
CREATE OR REPLACE FUNCTION fn_audit_log_immutable()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is strictly append-only (FR-13.2): % forbidden', TG_OP;
END;
$$;

CREATE TRIGGER trg_audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log_immutable();

CREATE TRIGGER trg_audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_log_immutable();

-- Chain integrity verifier callable by Admin Audit Console
CREATE OR REPLACE FUNCTION verify_audit_log_chain()
RETURNS TABLE (
    is_valid            BOOLEAN,
    entries_checked     BIGINT,
    first_broken_id     BIGINT,
    reason              TEXT
) LANGUAGE plpgsql STABLE AS $$
DECLARE
    v_row       RECORD;
    v_expected  CHAR(64) := repeat('0', 64);
    v_calc      CHAR(64);
    v_payload   TEXT;
    v_count     BIGINT := 0;
BEGIN
    FOR v_row IN SELECT * FROM audit_log ORDER BY id ASC LOOP
        v_count := v_count + 1;
        IF v_row.prev_entry_hash <> v_expected THEN
            RETURN QUERY SELECT FALSE, v_count, v_row.id, 'prev_entry_hash mismatch (gap or reorder)';
            RETURN;
        END IF;

        v_payload := concat_ws('|',
            v_row.prev_entry_hash,
            to_char(v_row.event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            COALESCE(v_row.user_id::text, ''),
            v_row.username_snapshot,
            v_row.role_snapshot,
            v_row.computer_name,
            v_row.event_type::text,
            COALESCE(v_row.case_id::text, ''),
            COALESCE(v_row.source_file_ref, ''),
            COALESCE(v_row.model_version, ''),
            v_row.details_json::text
        );
        v_calc := encode(digest(convert_to(v_payload, 'UTF8'), 'sha256'), 'hex');
        IF v_row.entry_hash <> v_calc THEN
            RETURN QUERY SELECT FALSE, v_count, v_row.id, 'entry_hash mismatch (row content altered)';
            RETURN;
        END IF;

        v_expected := v_row.entry_hash;
    END LOOP;

    RETURN QUERY SELECT TRUE, v_count, NULL::BIGINT, 'OK';
END;
$$;

-- Separately signed audit chain-head checkpoints (Ed25519 key in OS Keystore,
-- NOT inside PostgreSQL) to detect DBA trigger-disable + full chain rewrites.
CREATE TABLE audit_chain_checkpoints (
    id                  BIGSERIAL PRIMARY KEY,
    signed_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_audit_id       BIGINT NOT NULL REFERENCES audit_log(id),
    last_entry_hash     CHAR(64) NOT NULL,
    entry_count         BIGINT NOT NULL,
    signing_key_id      TEXT NOT NULL,
    ed25519_signature   TEXT NOT NULL,       -- base64 signature over canonical checkpoint JSON
    exported_off_host   BOOLEAN NOT NULL DEFAULT FALSE,
    exported_at         TIMESTAMPTZ
);

CREATE INDEX idx_audit_checkpoints_time ON audit_chain_checkpoints (signed_at DESC);

-- ============================================================================
-- 15. CANONICAL PHONE, CGNAT IP CORRELATION & CROSS-CASE LINKS
-- ============================================================================

-- Single canonical format: E.164 digits WITHOUT '+' (Indian mobile: 91XXXXXXXXXX)
CREATE OR REPLACE FUNCTION normalize_phone_e164(p_raw TEXT)
RETURNS TEXT LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    v_digits TEXT;
BEGIN
    IF p_raw IS NULL THEN
        RETURN NULL;
    END IF;
    v_digits := regexp_replace(p_raw, '[^0-9]', '', 'g');
    IF v_digits = '' THEN
        RETURN NULL;
    END IF;
    IF length(v_digits) = 10 AND v_digits ~ '^[6-9]' THEN
        RETURN '91' || v_digits;
    ELSIF length(v_digits) = 11 AND v_digits ~ '^0[6-9]' THEN
        RETURN '91' || substring(v_digits FROM 2);
    ELSIF length(v_digits) = 14 AND v_digits LIKE '0091%' THEN
        RETURN substring(v_digits FROM 3);
    ELSIF v_digits LIKE '00%' AND length(v_digits) > 9 THEN
        RETURN substring(v_digits FROM 3);
    END IF;
    RETURN v_digits;
END;
$$;

-- CGNAT-aware tiered IP correlation (FR-8.3)
-- STRONG: public_ip + source_port + overlapping time window
-- MEDIUM: public_ip + overlapping time window (port absent)
-- WEAK_CGNAT_AMBIGUOUS: public_ip only (high CGNAT false-positive risk)
CREATE OR REPLACE FUNCTION find_ip_correlations(
    p_owner_user_id UUID,
    p_case_id       UUID,
    p_window_sec    INTEGER DEFAULT 300
)
RETURNS TABLE (
    ip_address          INET,
    match_tier          ip_match_tier,
    source_record_id    BIGINT,
    source_file_name    TEXT,
    source_row_no       INTEGER,
    source_port         INTEGER,
    source_start        TIMESTAMPTZ,
    matched_case_id     UUID,
    matched_crime_no    TEXT,
    matched_record_id   BIGINT,
    matched_file_name   TEXT,
    matched_row_no      INTEGER,
    matched_port        INTEGER,
    matched_start       TIMESTAMPTZ,
    cgnat_warning       TEXT
) LANGUAGE sql STABLE AS $$
    SELECT
        COALESCE(a.public_ip, a.source_ip) AS ip_address,
        CASE
            WHEN a.source_port IS NOT NULL AND b.source_port IS NOT NULL
                 AND a.source_port = b.source_port
                 AND a.session_start IS NOT NULL AND b.session_start IS NOT NULL
                 AND tstzrange(a.session_start - make_interval(secs => p_window_sec),
                               COALESCE(a.session_end, a.session_start) + make_interval(secs => p_window_sec))
                     && tstzrange(b.session_start, COALESCE(b.session_end, b.session_start))
            THEN 'STRONG'::ip_match_tier
            WHEN a.session_start IS NOT NULL AND b.session_start IS NOT NULL
                 AND tstzrange(a.session_start - make_interval(secs => p_window_sec),
                               COALESCE(a.session_end, a.session_start) + make_interval(secs => p_window_sec))
                     && tstzrange(b.session_start, COALESCE(b.session_end, b.session_start))
            THEN 'MEDIUM'::ip_match_tier
            ELSE 'WEAK_CGNAT_AMBIGUOUS'::ip_match_tier
        END AS match_tier,
        a.id,
        fa.file_name,
        a.source_row_no,
        a.source_port,
        a.session_start,
        cb.id,
        cb.crime_number,
        b.id,
        fb.file_name,
        b.source_row_no,
        b.source_port,
        b.session_start,
        'Shared CGNAT public IP risk — verify source port and UTC-normalized timestamp.' AS cgnat_warning
    FROM ipdr_records a
    JOIN cases ca      ON ca.id = a.case_id
    JOIN case_files fa ON fa.id = a.case_file_id
    JOIN ipdr_records b
      ON COALESCE(a.public_ip, a.source_ip) = COALESCE(b.public_ip, b.source_ip)
     AND a.id <> b.id
    JOIN cases cb      ON cb.id = b.case_id
    JOIN case_files fb ON fb.id = b.case_file_id
    WHERE ca.owner_user_id = p_owner_user_id
      AND cb.owner_user_id = p_owner_user_id
      AND a.case_id        = p_case_id;
$$;

-- ============================================================================
-- 16. CROSS-CASE ENTITY LINK FUNCTION (FR-2.4)
-- ============================================================================
CREATE OR REPLACE FUNCTION find_cross_case_links(
    p_owner_user_id UUID,
    p_case_id       UUID,
    p_entity_types  entity_type[] DEFAULT NULL
)
RETURNS TABLE (
    entity_type         entity_type,
    normalized_value    TEXT,
    display_value       TEXT,
    source_file_name    TEXT,
    source_row_no       INTEGER,
    source_page_no      INTEGER,
    linked_case_id      UUID,
    linked_crime_number TEXT,
    linked_file_name    TEXT,
    linked_row_no       INTEGER,
    linked_page_no      INTEGER,
    linked_role_hint    TEXT,
    any_ocr             BOOLEAN
) LANGUAGE sql STABLE AS $$
    SELECT DISTINCT
        a.entity_type,
        a.normalized_value,
        a.display_value,
        fa.file_name        AS source_file_name,
        a.source_row_no,
        a.source_page_no,
        c.id                AS linked_case_id,
        c.crime_number      AS linked_crime_number,
        fb.file_name        AS linked_file_name,
        b.source_row_no     AS linked_row_no,
        b.source_page_no    AS linked_page_no,
        b.role_hint         AS linked_role_hint,
        (a.is_ocr OR b.is_ocr) AS any_ocr
    FROM case_entities a
    JOIN case_entities b
      ON a.owner_user_id    = b.owner_user_id
     AND a.entity_type      = b.entity_type
     AND a.normalized_value = b.normalized_value
     AND a.case_id         <> b.case_id
    JOIN cases c       ON c.id  = b.case_id
    JOIN case_files fa ON fa.id = a.case_file_id
    JOIN case_files fb ON fb.id = b.case_file_id
    WHERE a.owner_user_id = p_owner_user_id
      AND a.case_id       = p_case_id
      AND a.ocr_review_ok = TRUE
      AND b.ocr_review_ok = TRUE
      AND (p_entity_types IS NULL OR a.entity_type = ANY(p_entity_types))
    ORDER BY a.entity_type, a.normalized_value, c.crime_number;
$$;

-- ============================================================================
-- 17. LEAST-PRIVILEGE GRANTS
-- ============================================================================
GRANT USAGE ON SCHEMA public TO app_runtime, app_audit_reader;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    system_settings, users, auth_sessions, model_releases, cases, case_files,
    import_jobs, job_items, cdr_records, ipdr_records, caf_records,
    bank_transactions, import_rejections, ocr_pages, ocr_fields,
    document_chunks, case_entities, chat_sessions, chat_messages,
    case_memory_summaries, document_templates, generated_documents,
    bsa63_certificates, workflow_runs, anonymised_exports
TO app_runtime;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_runtime;

-- FR-13.2: Strictly append-only on audit_log and audit_chain_checkpoints!
REVOKE ALL ON audit_log FROM app_runtime, app_audit_reader;
GRANT SELECT, INSERT ON audit_log TO app_runtime;
GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO app_runtime;
GRANT SELECT ON audit_log TO app_audit_reader;

REVOKE ALL ON audit_chain_checkpoints FROM app_runtime, app_audit_reader;
GRANT SELECT, INSERT ON audit_chain_checkpoints TO app_runtime;
GRANT USAGE, SELECT ON SEQUENCE audit_chain_checkpoints_id_seq TO app_runtime;
GRANT SELECT ON audit_chain_checkpoints TO app_audit_reader;

-- ============================================================================
-- 18. DEFAULT SYSTEM SETTINGS
-- ============================================================================
INSERT INTO system_settings (key, value_json, description) VALUES
    ('default_lock_timeout_min', '30', 'Default application inactivity lock timeout in minutes (FR-1.4)'),
    ('default_source_timezone', '"Asia/Kolkata"', 'Default prompt timezone when file omits explicit TZ (IST +05:30)'),
    ('canonical_phone_format', '"E164_NO_PLUS"', 'Single canonical phone format: 91XXXXXXXXXX for Indian mobiles'),
    ('ip_correlation_window_sec', '300', 'Default CGNAT overlap window in seconds for tiered IP matching (FR-8.3)'),
    ('require_dual_signoff_anon_export', 'true', 'Recommended policy: require both IO and Admin sign-off for anonymised exports (FR-15.6)'),
    ('ocr_min_confidence', '80', 'OCR confidence threshold below which fields are flagged for IO review (FR-6.4)'),
    ('call_bank_correlation_window_min', '60', 'Default time window in minutes for matching calls with bank txns (FR-8.3)'),
    ('night_window_hours', '{"start": "22:00", "end": "05:00"}', 'Default night-time activity window (FR-8.4)'),
    ('round_amount_units', '[5000, 10000, 50000, 100000]', 'Round-amount transfer units for financial pattern indicator (FR-8.5)'),
    ('rapid_credit_debit_minutes', '120', 'Max minutes between credit and subsequent debit to flag indicator (FR-8.5)'),
    ('rapid_credit_debit_pct', '75', 'Minimum debit/credit percentage to flag rapid pass-through indicator (FR-8.5)'),
    ('memory_context_budget_ratio', '0.60', 'Share of model context allocated to conversation history before summarizing (FR-11.2)')
ON CONFLICT (key) DO NOTHING;

COMMIT;
