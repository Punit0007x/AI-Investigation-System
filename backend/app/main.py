"""FastAPI local loopback daemon — Complete Phases 1–5 (FR-1 through FR-16)."""

from __future__ import annotations

import platform
import subprocess
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field

from .ai_orchestrator import handle_chat_turn, is_local_llm_available, stream_chat_turn
from .analytics import correlate_calls_and_bank, get_call_rankings, get_number_profile
from .analytics_full import (
    build_case_summary,
    correlate_ip_addresses,
    detect_financial_patterns,
    detect_investigation_gaps,
    detect_telecom_patterns,
    get_cross_case_links,
    run_bounded_workflow,
)
from .anonymiser import build_anonymised_preview, export_anonymised_bundle
from .audit_signer import export_audit_log, sign_audit_chain_head, verify_chain_and_checkpoints
from .config import FRONTEND_DIR, LLM_BASE_URL, LLM_MODEL_NAME, OUTPUTS_DIR, PROJECT_ROOT
from .db import ensure_schema_and_seed, get_conn
from .docgen import generate_bsa63_certificate_draft, generate_notice_docx
from .docgen_full import generate_case_report_files, generate_email_draft_txt, list_templates, save_template
from .logging_utils import log_event
from .model_manager import activate_model, install_modelpack, list_models
from .ocr_engine import get_ocr_pages, review_ocr_field, run_ocr_for_files
from .parsers_full import parse_files_with_job, scan_folder_full
from .security import (
    create_session,
    get_active_model_version,
    get_current_session,
    hash_password,
    require_admin,
    require_io,
    verify_password,
    write_audit_event,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    ensure_schema_and_seed()
    log_event("SERVER_START", component="fastapi")
    yield
    log_event("SERVER_STOP", component="fastapi")


app = FastAPI(
    title="AI Investigation Chat & CoWork System — Full Local Edition",
    version="1.0.0",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------
class LoginReq(BaseModel):
    username: str
    password: str

class UnlockReq(BaseModel):
    password: str

class CreateCaseReq(BaseModel):
    crime_number: str = Field(min_length=1)
    incident_date: date
    station: str = Field(min_length=1)
    district: str = Field(min_length=1)
    description: str = Field(min_length=1)

class BindFolderReq(BaseModel):
    evidence_folder_path: str = Field(min_length=1)
    evidence_drive_label: str | None = None

class OverrideTypeReq(BaseModel):
    record_type: str = Field(pattern="^(CDR|IPDR|CAF|BANK_STATEMENT|OTHER)$")

class ParseReq(BaseModel):
    file_ids: list[str] = Field(min_length=1)
    confirmed: bool
    source_timezones: dict[str, str] | None = None

class OcrRunReq(BaseModel):
    file_ids: list[str] = Field(min_length=1)
    languages: str = "eng+tam"
    min_confidence: float | None = Field(default=None, ge=0, le=100)

class OcrReviewReq(BaseModel):
    action: str = Field(pattern="^(APPROVE|EDIT)$")
    verified_value: str | None = None
    review_note: str | None = None

class ChatReq(BaseModel):
    message: str = Field(min_length=1)
    explicit_legal_request: bool = False

class WorkflowReq(BaseModel):
    workflow_name: str = Field(pattern="^(profile_suspect|trace_bank_trail)$")
    params: dict[str, Any] = Field(default_factory=dict)

class NoticeReq(BaseModel):
    recipient_org: str
    subject: str
    target_identifier: str
    date_range: str
    doc_category: str = Field(default="LETTER_TELECOM", pattern="^(LETTER_TELECOM|LETTER_BANK)$")
    doc_group_id: str | None = None

class ReportReq(BaseModel):
    title: str = "Investigation Case Report"

class EmailDraftReq(BaseModel):
    recipient_email: str
    subject: str
    body: str

class Bsa63Req(BaseModel):
    file_ids: list[str] = Field(min_length=1)
    part_a_custodian_name: str
    part_a_designation: str = ""
    part_b_expert_name: str = ""
    part_b_expert_qualification: str = ""

class CreateUserReq(BaseModel):
    username: str
    display_name: str
    password: str = Field(min_length=8)
    role: str = Field(pattern="^(IO|ADMIN)$")

class AuditExportReq(BaseModel):
    format: str = Field(default="CSV", pattern="^(CSV|JSONL)$")

class AnonPreviewReq(BaseModel):
    case_id: str
    include_chat: bool = True
    extra_terms: list[str] = Field(default_factory=list)

class AnonExportReq(BaseModel):
    preview_id: str
    admin_confirmed_no_pii: bool
    io_signoff_user_id: str | None = None

class ModelInstallReq(BaseModel):
    package_path: str


def _get_owned_case(case_id: str, user: dict[str, Any]) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM cases WHERE id = %s AND owner_user_id = %s", (case_id, user["id"]))
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Case not found or not owned by caller.")
    return row


# ---------------------------------------------------------------------------
# UI & Health
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def serve_ui():
    return HTMLResponse((FRONTEND_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/v1/health")
def health():
    llm_up = is_local_llm_available()
    return {
        "status": "ok",
        "db_ready": True,
        "ocr_ready": True,
        "offline_mode": True,
        "active_model_version": f"ollama:{LLM_MODEL_NAME}" if llm_up else get_active_model_version(),
        "llm_configured": llm_up,
        "llm_base_url": LLM_BASE_URL if llm_up else None,
        "sample_evidence_path": str((PROJECT_ROOT / "sample_evidence" / "CR-102-2026").resolve()),
    }


@app.post("/api/v1/system/pick-folder")
def pick_folder(user: dict[str, Any] = Depends(require_io)):
    """Open native OS folder picker dialog for non-technical IO usability."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        proc = subprocess.run(
            ["osascript", "-e", 'POSIX path of (choose folder with prompt "Select Case Evidence Folder (Read-Only)")'],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return {"folder_path": proc.stdout.strip().rstrip("/")}
        return {"folder_path": None}
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        selected = filedialog.askdirectory(title="Select Case Evidence Folder (Read-Only)")
        root.destroy()
        return {"folder_path": selected or None}
    except Exception:
        return {"folder_path": None}


# ---------------------------------------------------------------------------
# Auth & App-Only Lock (FR-1.1 - FR-1.4)
# ---------------------------------------------------------------------------
@app.post("/api/v1/auth/login")
def login(req: LoginReq):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE lower(username) = lower(%s)", (req.username.strip(),))
            user = cur.fetchone()
            if not user or not user["is_active"] or not verify_password(req.password, user["password_hash"]):
                write_audit_event(event_type="LOGIN_FAILURE", username_fallback=req.username.strip(), role_fallback="UNKNOWN", conn=conn)
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
            cur.execute("UPDATE users SET last_login_at = now(), failed_attempts = 0 WHERE id = %s", (user["id"],))
            write_audit_event(event_type="LOGIN_SUCCESS", user=user, conn=conn)
    token = create_session(str(user["id"]))
    return {
        "access_token": token,
        "token_type": "bearer",
        "lock_timeout_min": user["lock_timeout_min"],
        "user": {k: (str(user[k]) if k == "id" else user[k]) for k in ("id", "username", "display_name", "role", "preferred_lang")},
    }


@app.get("/api/v1/auth/me")
def me(session: dict[str, Any] = Depends(get_current_session)):
    return {
        "user": {k: (str(session[k]) if k == "id" else session[k]) for k in ("id", "username", "display_name", "role", "preferred_lang")},
        "session_state": session["state"],
        "lock_timeout_min": session["lock_timeout_min"],
    }


@app.post("/api/v1/auth/lock")
def lock_app(session: dict[str, Any] = Depends(get_current_session)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE auth_sessions SET state = 'LOCKED', locked_at = now() WHERE id = %s", (session["session_id"],))
            write_audit_event(event_type="SESSION_LOCK", user=session, conn=conn)
    return {"session_state": "LOCKED"}


@app.post("/api/v1/auth/unlock")
def unlock_app(req: UnlockReq, session: dict[str, Any] = Depends(get_current_session)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM users WHERE id = %s", (session["id"],))
            if not verify_password(req.password, cur.fetchone()["password_hash"]):
                raise HTTPException(status_code=401, detail="Wrong password")
            cur.execute("UPDATE auth_sessions SET state = 'ACTIVE', last_activity_at = now(), locked_at = NULL WHERE id = %s", (session["session_id"],))
            write_audit_event(event_type="SESSION_UNLOCK", user=session, conn=conn)
    return {"session_state": "ACTIVE"}


@app.post("/api/v1/auth/logout", status_code=204)
def logout(session: dict[str, Any] = Depends(get_current_session)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE auth_sessions SET state = 'LOGGED_OUT', ended_at = now() WHERE id = %s", (session["session_id"],))
            write_audit_event(event_type="LOGOUT", user=session, conn=conn)


# ---------------------------------------------------------------------------
# Cases & Cross-Case Links (FR-2.1 - FR-2.4)
# ---------------------------------------------------------------------------
@app.get("/api/v1/cases")
def list_cases(user: dict[str, Any] = Depends(require_io)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, crime_number, incident_date, station, district, description, evidence_folder_path, status, last_activity_at FROM cases WHERE owner_user_id = %s ORDER BY last_activity_at DESC", (user["id"],))
            return cur.fetchall()


@app.post("/api/v1/cases", status_code=201)
def create_case(req: CreateCaseReq, user: dict[str, Any] = Depends(require_io)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            try:
                cur.execute(
                    "INSERT INTO cases (owner_user_id, crime_number, incident_date, station, district, description) VALUES (%s,%s,%s,%s,%s,%s) RETURNING *",
                    (user["id"], req.crime_number.strip(), req.incident_date, req.station.strip(), req.district.strip(), req.description.strip()),
                )
                row = cur.fetchone()
            except Exception as exc:
                if "uq_owner_crime_number" in str(exc):
                    raise HTTPException(status_code=409, detail="Duplicate crime number for this IO.")
                raise
            write_audit_event(event_type="CASE_CREATE", user=user, case_id=str(row["id"]), conn=conn)
    return row


@app.post("/api/v1/cases/{case_id}/folder")
def bind_folder(case_id: str, req: BindFolderReq, user: dict[str, Any] = Depends(require_io)):
    case = _get_owned_case(case_id, user)
    if case["evidence_folder_path"]:
        raise HTTPException(status_code=409, detail="Case already linked to a folder (FR-2.2).")
    target = Path(req.evidence_folder_path).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        raise HTTPException(status_code=422, detail="Folder does not exist.")
    if target == OUTPUTS_DIR or OUTPUTS_DIR in target.parents or target in OUTPUTS_DIR.parents:
        raise HTTPException(status_code=422, detail="Cannot bind system outputs directory (FR-12.6).")
    with get_conn() as conn:
        with conn.cursor() as cur:
            try:
                cur.execute("UPDATE cases SET evidence_folder_path = %s, evidence_drive_label = %s, last_activity_at = now() WHERE id = %s RETURNING *", (str(target), req.evidence_drive_label, case_id))
                updated = cur.fetchone()
            except Exception as exc:
                if "unique" in str(exc).lower():
                    raise HTTPException(status_code=409, detail="Folder already assigned to another case (FR-2.2).")
                raise
            write_audit_event(event_type="FOLDER_ASSIGN", user=user, case_id=case_id, source_file_ref=str(target), conn=conn)
    return updated


@app.get("/api/v1/cases/{case_id}/cross-case-links")
def api_cross_case(case_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    write_audit_event(event_type="CROSS_CASE_LINK_VIEW", user=user, case_id=case_id)
    return get_cross_case_links(user["id"], case_id)


# ---------------------------------------------------------------------------
# Intake, Full Parsers & Resumable Jobs (FR-3, 4.1-4.2, 5.1-5.6, Sec 16)
# ---------------------------------------------------------------------------
@app.post("/api/v1/cases/{case_id}/scan")
def scan_folder(case_id: str, user: dict[str, Any] = Depends(require_io)):
    case = _get_owned_case(case_id, user)
    if not case["evidence_folder_path"]:
        raise HTTPException(status_code=422, detail="Link an evidence folder first.")
    files = scan_folder_full(case_id, case["evidence_folder_path"], user)
    return {"files_found": len(files), "files": files}


@app.get("/api/v1/cases/{case_id}/files")
def list_files(case_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM case_files WHERE case_id = %s ORDER BY file_name ASC", (case_id,))
            return cur.fetchall()


@app.patch("/api/v1/cases/{case_id}/files/{file_id}/record-type")
def override_type(case_id: str, file_id: str, req: OverrideTypeReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE case_files SET user_override_type = %s::record_type, updated_at = now() WHERE id = %s AND case_id = %s RETURNING *", (req.record_type, file_id, case_id))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="File not found")
            write_audit_event(event_type="FILE_TYPE_OVERRIDE", user=user, case_id=case_id, source_file_ref=row["file_name"], details={"new_type": req.record_type}, conn=conn)
    return row


@app.post("/api/v1/cases/{case_id}/parse")
def parse_files(case_id: str, req: ParseReq, user: dict[str, Any] = Depends(require_io)):
    if not req.confirmed:
        raise HTTPException(status_code=422, detail="Explicit confirmation required (FR-3.3).")
    case = _get_owned_case(case_id, user)
    return parse_files_with_job(case_id=case_id, evidence_folder_path=case["evidence_folder_path"], file_ids=req.file_ids, user=user, source_timezones=req.source_timezones)


@app.get("/api/v1/cases/{case_id}/files/{file_id}/import-summary")
def import_summary(case_id: str, file_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM case_files WHERE id = %s AND case_id = %s", (file_id, case_id))
            cf = cur.fetchone()
            if not cf:
                raise HTTPException(status_code=404, detail="File not found")
            cur.execute("SELECT source_row_no, source_page_no, raw_content, rejection_reason FROM import_rejections WHERE case_file_id = %s ORDER BY source_row_no", (file_id,))
            rej = cur.fetchall()
    return {
        "file_id": str(cf["id"]), "file_name": cf["file_name"], "status": cf["status"],
        "hash_verified_at_parse": cf["hash_verified_at_parse"], "source_timezone": cf["source_timezone"],
        "rows_read": cf["rows_read"], "rows_accepted": cf["rows_accepted"], "rows_rejected": cf["rows_rejected"],
        "warnings": cf["warnings_json"], "rejections": rej,
    }


@app.get("/api/v1/cases/{case_id}/files/{file_id}/source-preview")
def source_preview(
    case_id: str,
    file_id: str,
    row_no: int | None = None,
    page_no: int | None = None,
    user: dict[str, Any] = Depends(require_io),
):
    """Return exact cited record + surrounding ±3 rows or OCR page text (FR-5.5, FR-7.3)."""
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, file_name, effective_record_type, sha256_raw, source_timezone FROM case_files WHERE id = %s AND case_id = %s", (file_id, case_id))
            cf = cur.fetchone()
            if not cf:
                raise HTTPException(status_code=404, detail="File not found")
            rtype = cf["effective_record_type"]
            rows: list[dict[str, Any]] = []
            if page_no is not None:
                cur.execute("SELECT page_no, page_confidence, output_label, extracted_text FROM ocr_pages WHERE case_file_id = %s AND page_no = %s", (file_id, page_no))
                rows = cur.fetchall()
            elif row_no is not None:
                tbl = {"CDR": "cdr_records", "IPDR": "ipdr_records", "CAF": "caf_records", "BANK_STATEMENT": "bank_transactions"}.get(rtype)
                if tbl:
                    cur.execute(
                        f"SELECT source_row_no, raw_row_json FROM {tbl} WHERE case_file_id = %s AND source_row_no BETWEEN %s AND %s ORDER BY source_row_no ASC",
                        (file_id, max(1, row_no - 3), row_no + 3),
                    )
                    rows = cur.fetchall()
            return {"file": cf, "target_row_no": row_no, "target_page_no": page_no, "rows": rows}


@app.get("/api/v1/jobs")
def list_jobs(case_id: str | None = None, user: dict[str, Any] = Depends(require_io)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            if case_id:
                _get_owned_case(case_id, user)
                cur.execute("SELECT * FROM import_jobs WHERE case_id = %s ORDER BY created_at DESC LIMIT 50", (case_id,))
            else:
                cur.execute("SELECT * FROM import_jobs WHERE requested_by = %s ORDER BY created_at DESC LIMIT 50", (user["id"],))
            return cur.fetchall()


@app.post("/api/v1/jobs/{job_id}/resume")
def resume_job(job_id: str, user: dict[str, Any] = Depends(require_io)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM import_jobs WHERE id = %s AND requested_by = %s", (job_id, user["id"]))
            job = cur.fetchone()
            if not job:
                raise HTTPException(status_code=404, detail="Job not found")
            cur.execute("SELECT case_file_id FROM job_items WHERE job_id = %s AND status IN ('QUEUED','PAUSED','FAILED')", (job_id,))
            fids = [str(r["case_file_id"]) for r in cur.fetchall()]
    case = _get_owned_case(str(job["case_id"]), user)
    if not fids:
        return {"job_id": job_id, "status": "COMPLETED", "summaries": []}
    return parse_files_with_job(case_id=str(job["case_id"]), evidence_folder_path=case["evidence_folder_path"], file_ids=fids, user=user, existing_job_id=job_id)


# ---------------------------------------------------------------------------
# Local Tesseract (eng+tam) OCR Module v1.0 (FR-6.1 - FR-6.5)
# ---------------------------------------------------------------------------
@app.post("/api/v1/cases/{case_id}/ocr/run")
def api_ocr_run(case_id: str, req: OcrRunReq, user: dict[str, Any] = Depends(require_io)):
    case = _get_owned_case(case_id, user)
    try:
        return {"results": run_ocr_for_files(case_id=case_id, evidence_folder_path=case["evidence_folder_path"], file_ids=req.file_ids, user=user, languages=req.languages, min_confidence=req.min_confidence)}
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/api/v1/cases/{case_id}/ocr/files/{file_id}/pages")
def api_ocr_pages(case_id: str, file_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return get_ocr_pages(case_id, file_id)


@app.patch("/api/v1/cases/{case_id}/ocr/fields/{field_id}/review")
def api_ocr_review(case_id: str, field_id: str, req: OcrReviewReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    try:
        return review_ocr_field(case_id=case_id, field_id=field_id, action=req.action, user=user, verified_value=req.verified_value, review_note=req.review_note)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# ---------------------------------------------------------------------------
# Full Analytics, Patterns, Gaps & Bounded Workflows (FR-8, FR-9)
# ---------------------------------------------------------------------------
@app.get("/api/v1/cases/{case_id}/analytics/number-profile")
def api_number_profile(case_id: str, phone: str = Query(...), user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return get_number_profile(case_id, phone)

@app.get("/api/v1/cases/{case_id}/analytics/frequency")
def api_frequency(case_id: str, phone: str | None = None, window_start_hhmm: str | None = None, window_end_hhmm: str | None = None, top_n: int = 10, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return get_call_rankings(case_id, raw_phone=phone, window_start_hhmm=window_start_hhmm, window_end_hhmm=window_end_hhmm, top_n=top_n)

@app.get("/api/v1/cases/{case_id}/analytics/correlations")
def api_correlations(case_id: str, window_minutes: int = 60, ip_window_seconds: int = 300, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return {
        "call_bank": correlate_calls_and_bank(case_id, window_minutes=window_minutes),
        "ip_cgnat": correlate_ip_addresses(case_id, user["id"], window_seconds=ip_window_seconds),
    }

@app.get("/api/v1/cases/{case_id}/analytics/patterns")
def api_patterns(case_id: str, rapid_minutes: int = 120, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return {
        "telecom": detect_telecom_patterns(case_id),
        "financial": detect_financial_patterns(case_id, rapid_minutes=rapid_minutes),
    }

@app.get("/api/v1/cases/{case_id}/analytics/gaps")
def api_gaps(case_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return detect_investigation_gaps(case_id)

@app.get("/api/v1/cases/{case_id}/analytics/summary")
def api_summary(case_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return build_case_summary(case_id)

@app.post("/api/v1/cases/{case_id}/workflows/run")
def api_workflow(case_id: str, req: WorkflowReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    try:
        return run_bounded_workflow(case_id=case_id, user=user, workflow_name=req.workflow_name, params=req.params)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# ---------------------------------------------------------------------------
# Chat & Isolated Case Memory (FR-7, 10, 11)
# ---------------------------------------------------------------------------
@app.get("/api/v1/cases/{case_id}/chat/sessions")
def list_chat_sessions(case_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM chat_sessions WHERE case_id = %s ORDER BY last_message_at DESC", (case_id,))
            return cur.fetchall()

@app.post("/api/v1/cases/{case_id}/chat/sessions", status_code=201)
def create_chat_session(case_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    mver = get_active_model_version()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO chat_sessions (case_id, owner_user_id, title, model_version_snap) VALUES (%s,%s,'Investigation Chat',%s) RETURNING *", (case_id, user["id"], mver))
            row = cur.fetchone()
            write_audit_event(event_type="CHAT_SESSION_START", user=user, case_id=case_id, model_version=mver, conn=conn)
    return row

@app.get("/api/v1/cases/{case_id}/chat/sessions/{session_id}/messages")
def get_messages(case_id: str, session_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM chat_messages WHERE case_id = %s AND session_id = %s ORDER BY id ASC", (case_id, session_id))
            return cur.fetchall()

@app.post("/api/v1/cases/{case_id}/chat/sessions/{session_id}/messages")
def post_message(case_id: str, session_id: str, req: ChatReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return handle_chat_turn(case_id=case_id, session_id=session_id, message=req.message, user=user, explicit_legal_request=req.explicit_legal_request)


@app.post("/api/v1/cases/{case_id}/chat/sessions/{session_id}/messages/stream")
def post_message_stream(case_id: str, session_id: str, req: ChatReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return StreamingResponse(
        stream_chat_turn(case_id=case_id, session_id=session_id, message=req.message, user=user, explicit_legal_request=req.explicit_legal_request),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ---------------------------------------------------------------------------
# Templates & Full Document Generation (FR-4.3-4.4, FR-12, BSA §63(4))
# ---------------------------------------------------------------------------
@app.get("/api/v1/templates")
def api_list_templates(user: dict[str, Any] = Depends(require_io)):
    return list_templates(user["id"])

@app.post("/api/v1/templates", status_code=201)
async def api_upload_template(name: str = Form(...), doc_category: str = Form(...), file: UploadFile = File(...), user: dict[str, Any] = Depends(require_io)):
    content = await file.read()
    ext = Path(file.filename or "template.txt").suffix.lstrip(".")
    return save_template(name, doc_category, content, ext, user)

@app.get("/api/v1/cases/{case_id}/documents")
def list_documents(case_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM generated_documents WHERE case_id = %s ORDER BY created_at DESC", (case_id,))
            return cur.fetchall()

@app.post("/api/v1/cases/{case_id}/documents/notice", status_code=201)
def create_notice(case_id: str, req: NoticeReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return generate_notice_docx(case_id=case_id, user=user, recipient_org=req.recipient_org, subject=req.subject, target_identifier=req.target_identifier, date_range=req.date_range, doc_category=req.doc_category, doc_group_id=req.doc_group_id)

@app.post("/api/v1/cases/{case_id}/documents/report", status_code=201)
def create_report(case_id: str, req: ReportReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return {"documents": generate_case_report_files(case_id, user, title=req.title)}

@app.post("/api/v1/cases/{case_id}/documents/email-draft", status_code=201)
def create_email_draft(case_id: str, req: EmailDraftReq, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return generate_email_draft_txt(case_id=case_id, user=user, recipient_email=req.recipient_email, subject=req.subject, body=req.body)

@app.post("/api/v1/cases/{case_id}/documents/bsa63-draft", status_code=201)
def create_bsa63(case_id: str, req: Bsa63Req, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    return generate_bsa63_certificate_draft(case_id=case_id, user=user, file_ids=req.file_ids, part_a_custodian_name=req.part_a_custodian_name, part_a_designation=req.part_a_designation, part_b_expert_name=req.part_b_expert_name, part_b_expert_qualification=req.part_b_expert_qualification)

@app.get("/api/v1/cases/{case_id}/documents/{doc_id}/download")
def download_document(case_id: str, doc_id: str, user: dict[str, Any] = Depends(require_io)):
    _get_owned_case(case_id, user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM generated_documents WHERE id = %s AND case_id = %s", (doc_id, case_id))
            doc = cur.fetchone()
            if not doc:
                raise HTTPException(status_code=404, detail="Document not found")
            file_path = (OUTPUTS_DIR / doc["storage_rel_path"]).resolve()
            if OUTPUTS_DIR not in file_path.parents or not file_path.exists():
                raise HTTPException(status_code=404, detail="File missing on disk")
            write_audit_event(event_type="DOC_EXPORT", user=user, case_id=case_id, source_file_ref=f"{doc['storage_rel_path']} sha256:{doc['sha256']}", conn=conn)
    return FileResponse(path=str(file_path), filename=file_path.name)


# ---------------------------------------------------------------------------
# Admin-Only Routes (IO gets HTTP 403 — FR-1.3)
# ---------------------------------------------------------------------------
@app.get("/api/v1/admin/users")
def admin_list_users(user: dict[str, Any] = Depends(require_admin)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, username, display_name, role, is_active, lock_timeout_min, last_login_at FROM users ORDER BY username")
            return cur.fetchall()

@app.post("/api/v1/admin/users", status_code=201)
def admin_create_user(req: CreateUserReq, user: dict[str, Any] = Depends(require_admin)):
    pw_hash = hash_password(req.password)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO users (username, display_name, password_hash, role, created_by) VALUES (%s,%s,%s,%s::user_role,%s) RETURNING id, username, display_name, role, is_active", (req.username.strip(), req.display_name.strip(), pw_hash, req.role, user["id"]))
            created = cur.fetchone()
            write_audit_event(event_type="USER_CREATE", user=user, details={"created_username": req.username, "role": req.role}, conn=conn)
    return created

@app.get("/api/v1/admin/audit-log")
def admin_audit_log(limit: int = Query(150, ge=1, le=500), user: dict[str, Any] = Depends(require_admin)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            write_audit_event(event_type="AUDIT_VIEW", user=user, conn=conn)
            cur.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT %s", (limit,))
            return cur.fetchall()

@app.get("/api/v1/admin/audit-log/verify")
def admin_verify_audit(user: dict[str, Any] = Depends(require_admin)):
    return verify_chain_and_checkpoints()

@app.post("/api/v1/admin/audit-log/checkpoints/sign", status_code=201)
def admin_sign_audit_head(user: dict[str, Any] = Depends(require_admin)):
    return sign_audit_chain_head(user)

@app.post("/api/v1/admin/audit-log/export")
def admin_export_audit(req: AuditExportReq, user: dict[str, Any] = Depends(require_admin)):
    out_path, sha = export_audit_log(user, fmt=req.format)
    return FileResponse(path=str(out_path), filename=out_path.name, headers={"X-Export-SHA256": sha})

@app.get("/api/v1/admin/cases-meta")
def admin_list_cases_meta(user: dict[str, Any] = Depends(require_admin)):
    """Metadata-only list for Admin Anonymiser selection (no chat/record content exposed)."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, crime_number, station, district, status FROM cases ORDER BY last_activity_at DESC")
            return cur.fetchall()

@app.post("/api/v1/admin/anonymise/preview")
def admin_anon_preview(req: AnonPreviewReq, user: dict[str, Any] = Depends(require_admin)):
    try:
        return build_anonymised_preview(admin_user=user, case_id=req.case_id, include_chat=req.include_chat, extra_terms=req.extra_terms)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.post("/api/v1/admin/anonymise/export")
def admin_anon_export(req: AnonExportReq, user: dict[str, Any] = Depends(require_admin)):
    try:
        return export_anonymised_bundle(admin_user=user, preview_id=req.preview_id, admin_confirmed_no_pii=req.admin_confirmed_no_pii, io_signoff_user_id=req.io_signoff_user_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

@app.get("/api/v1/admin/models")
def admin_list_models(user: dict[str, Any] = Depends(require_admin)):
    return list_models()

@app.post("/api/v1/admin/models/install", status_code=201)
def admin_install_model(req: ModelInstallReq, user: dict[str, Any] = Depends(require_admin)):
    try:
        return install_modelpack(req.package_path, user)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))

@app.post("/api/v1/admin/models/{model_id}/activate")
def admin_activate_model(model_id: str, user: dict[str, Any] = Depends(require_admin)):
    try:
        return activate_model(model_id, user)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
