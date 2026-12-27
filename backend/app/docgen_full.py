"""Full document generation: Templates, Reports (PDF+DOCX), Letters (PDF+DOCX), Email Drafts (TXT) & BSA §63(4)."""

from __future__ import annotations

import hashlib
import html
import json
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from docx import Document
from fpdf import FPDF

from .config import BSA63_DRAFT_BANNER, EXACT_REPORT_DISCLAIMER, OUTPUTS_DIR, TEMPLATES_DIR
from .db import get_conn
from .normalizers import sha256_file_readonly
from .security import get_active_model_version, write_audit_event

_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


def _write_pdf_basic(title: str, paragraphs: list[str], table_rows: list[list[str]] | None, out_path: Path) -> None:
    """Render Unicode Tamil+English PDF via WeasyPrint (HarfBuzz/Pango), falling back to fpdf2."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    weasy = shutil.which("weasyprint") or ("/opt/homebrew/bin/weasyprint" if Path("/opt/homebrew/bin/weasyprint").exists() else None)
    if weasy:
        p_html = "".join(f"<p>{html.escape(str(p))}</p>" for p in paragraphs)
        t_html = ""
        if table_rows:
            hdr = "".join(f"<th>{html.escape(str(c))}</th>" for c in table_rows[0])
            body = "".join("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in r) + "</tr>" for r in table_rows[1:])
            t_html = f"<table><thead><tr>{hdr}</tr></thead><tbody>{body}</tbody></table>"
        doc_html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>
            @page {{ size: A4; margin: 18mm; }}
            body {{ font-family: "Tamil Sangam MN", "Noto Sans Tamil", "InaiMathi", -apple-system, sans-serif; font-size: 10.5pt; color: #0f172a; line-height: 1.45; }}
            h1 {{ font-size: 15pt; border-bottom: 2px solid #1e293b; padding-bottom: 6px; margin-bottom: 12px; }}
            p {{ margin: 4px 0; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 8.5pt; }}
            th, td {{ border: 1px solid #cbd5e1; padding: 5px 6px; text-align: left; word-break: break-all; }}
            th {{ background: #f1f5f9; }}
        </style></head><body><h1>{html.escape(title)}</h1>{p_html}{t_html}</body></html>"""
        with tempfile.NamedTemporaryFile("w", suffix=".html", encoding="utf-8", delete=True) as tmp:
            tmp.write(doc_html)
            tmp.flush()
            proc = subprocess.run([weasy, tmp.name, str(out_path)], capture_output=True, text=True, check=False)
            if proc.returncode == 0 and out_path.exists():
                return

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    safe = lambda s: str(s).encode("latin-1", "replace").decode("latin-1")
    pdf.multi_cell(0, 8, safe(title))
    pdf.ln(3)
    pdf.set_font("Helvetica", "", 10)
    for p in paragraphs:
        pdf.multi_cell(0, 6, safe(p))
        pdf.ln(1)
    if table_rows:
        pdf.ln(2)
        col_w = 190 / max(len(table_rows[0]), 1)
        pdf.set_font("Helvetica", "", 7)
        for row in table_rows:
            for val in row:
                pdf.cell(col_w, 6, safe(val)[:36], border=1)
            pdf.ln()
    pdf.output(str(out_path))


def _write_docx(title: str, paragraphs: list[str], table_rows: list[list[str]] | None, out_path: Path) -> None:
    doc = Document()
    doc.add_heading(title, level=1)
    for p in paragraphs:
        doc.add_paragraph(p)
    if table_rows:
        tbl = doc.add_table(rows=len(table_rows), cols=len(table_rows[0]))
        tbl.style = "Table Grid"
        for ri, row in enumerate(table_rows):
            for ci, val in enumerate(row):
                tbl.cell(ri, ci).text = str(val)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))


def save_template(name: str, doc_category: str, file_bytes: bytes, file_ext: str, user: dict[str, Any]) -> dict[str, Any]:
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    tid = str(uuid.uuid4())
    ext = file_ext.lower().lstrip(".")
    rel = f"{tid}.{ext}"
    out = TEMPLATES_DIR / rel
    out.write_bytes(file_bytes)
    sha = hashlib.sha256(file_bytes).hexdigest()

    text = ""
    if ext == "txt":
        text = file_bytes.decode("utf-8", errors="replace")
    elif ext == "docx":
        d = Document(str(out))
        text = "\n".join(p.text for p in d.paragraphs)
    req_vars = sorted(set(_PLACEHOLDER_RE.findall(text)))

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO document_templates (id, owner_user_id, name, doc_category, file_ext, storage_rel_path, sha256, required_vars_json)
                VALUES (%s, %s, %s, %s::doc_category, %s, %s, %s, %s::jsonb)
                RETURNING *
                """,
                (tid, user["id"], name, doc_category, ext, rel, sha, json.dumps(req_vars)),
            )
            row = cur.fetchone()
            write_audit_event(event_type="TEMPLATE_UPLOAD", user=user, source_file_ref=f"{name} sha256:{sha}", conn=conn)
    return row


def list_templates(user_id: str) -> list[dict[str, Any]]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM document_templates WHERE owner_user_id = %s AND is_active = TRUE ORDER BY created_at DESC", (user_id,))
            return cur.fetchall()


def generate_case_report_files(case_id: str, user: dict[str, Any], title: str = "Investigation Case Report") -> list[dict[str, Any]]:
    """FR-4.3 REPORT: MUST include case no, source filenames, SHA-256 hashes, user, timestamp & EXACT disclaimer."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    group_id = str(uuid.uuid4())
    model_ver = get_active_model_version()
    created: list[dict[str, Any]] = []

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
            case = cur.fetchone()
            cur.execute("SELECT file_name, size_bytes, sha256_raw, rows_accepted, rows_rejected, status FROM case_files WHERE case_id = %s ORDER BY file_name", (case_id,))
            files = cur.fetchall()
            cur.execute("SELECT COALESCE(MAX(version_num), 0) + 1 AS nv FROM generated_documents WHERE doc_group_id = %s", (group_id,))
            ver = cur.fetchone()["nv"]

            manifest = [{"file_name": f["file_name"], "sha256_raw": f["sha256_raw"], "size_bytes": f["size_bytes"]} for f in files]
            paragraphs = [
                f"Case / Crime Number: {case['crime_number']}",
                f"Station / District: {case['station']}, {case['district']}",
                f"Generated By: {user['display_name']} ({user['username']})",
                f"Timestamp: {now_str}",
                f"Model Version: {model_ver}",
                "",
                EXACT_REPORT_DISCLAIMER,
                "",
                f"Summary Description: {case['description']}",
            ]
            table_rows = [["Source File", "Size (B)", "SHA-256 Hash", "Accepted/Rej", "Status"]]
            for f in files:
                table_rows.append([f["file_name"], str(f["size_bytes"]), f["sha256_raw"], f"{f['rows_accepted']}/{f['rows_rejected']}", f["status"]])

            for fmt in ("DOCX", "PDF"):
                fmt_group_id = str(uuid.uuid4())
                ext = fmt.lower()
                rel = f"{case_id}/documents/{fmt_group_id}/v{ver}_report.{ext}"
                out = (OUTPUTS_DIR / rel).resolve()
                if fmt == "DOCX":
                    _write_docx(title, paragraphs, table_rows, out)
                else:
                    _write_pdf_basic(title, paragraphs, table_rows, out)
                sha, _ = sha256_file_readonly(out)
                cur.execute(
                    """
                    INSERT INTO generated_documents
                      (doc_group_id, version_num, case_id, doc_category, title, format,
                       storage_rel_path, sha256, includes_source_hashes, includes_disclaimer,
                       source_files_manifest_json, generated_by, model_version_snap)
                    VALUES (%s, %s, %s, 'REPORT', %s, %s::doc_format, %s, %s, TRUE, TRUE, %s::jsonb, %s, %s)
                    RETURNING *
                    """,
                    (fmt_group_id, ver, case_id, f"{title} (v{ver})", fmt, rel, sha, json.dumps(manifest), user["id"], model_ver),
                )
                row = cur.fetchone()
                created.append(row)
                write_audit_event(event_type="DOC_GENERATE", user=user, case_id=case_id, source_file_ref=f"{rel} sha256:{sha}", model_version=model_ver, details={"category": "REPORT", "format": fmt}, conn=conn)
    return created


def generate_email_draft_txt(
    *,
    case_id: str,
    user: dict[str, Any],
    recipient_email: str,
    subject: str,
    body: str,
) -> dict[str, Any]:
    """FR-4.3 & FR-12.4-12.5: Plain-text email draft ONLY. NO hashes, NO source filenames, NO disclaimer, NO SMTP."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    group_id = str(uuid.uuid4())
    model_ver = get_active_model_version()

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number FROM cases WHERE id = %s", (case_id,))
            crime_no = cur.fetchone()["crime_number"]
            content = (
                f"To: {recipient_email}\n"
                f"Subject: {subject}\n"
                f"Case Number: {crime_no}\n"
                f"Generated By: {user['display_name']} ({user['username']})\n"
                f"Timestamp: {now_str}\n"
                f"------------------------------------------------------------\n"
                f"{body}\n"
            )
            rel = f"{case_id}/documents/{group_id}/v1_email_draft.txt"
            out = (OUTPUTS_DIR / rel).resolve()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(content, encoding="utf-8")
            sha, _ = sha256_file_readonly(out)

            cur.execute(
                """
                INSERT INTO generated_documents
                  (doc_group_id, version_num, case_id, doc_category, title, format,
                   storage_rel_path, sha256, includes_source_hashes, includes_disclaimer,
                   source_files_manifest_json, supplied_fields_json, generated_by, model_version_snap)
                VALUES (%s, 1, %s, 'EMAIL_DRAFT', %s, 'TXT', %s, %s, FALSE, FALSE, '[]'::jsonb, %s::jsonb, %s, %s)
                RETURNING *
                """,
                (group_id, case_id, f"Email Draft — {subject}", rel, sha, json.dumps({"recipient_email": recipient_email}), user["id"], model_ver),
            )
            row = cur.fetchone()
            write_audit_event(event_type="DOC_GENERATE", user=user, case_id=case_id, source_file_ref=f"{rel} sha256:{sha}", model_version=model_ver, details={"category": "EMAIL_DRAFT"}, conn=conn)
    return {**row, "draft_text": content}
