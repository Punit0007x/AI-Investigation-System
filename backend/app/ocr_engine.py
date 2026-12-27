"""Local Tesseract 5 (eng+tam) OCR Pipeline with confidence gate & review workflow (FR-6.1 - FR-6.5)."""

from __future__ import annotations

import csv
import io
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import fitz  # pymupdf
from PIL import Image

from .config import OUTPUTS_DIR
from .db import get_conn
from .normalizers import sha256_file_readonly
from .security import write_audit_event


def _run_tesseract_tsv(img: Image.Image, languages: str = "eng+tam") -> tuple[str, float, list[dict[str, Any]]]:
    """Run local Tesseract binary and extract text + per-word confidence + bounding boxes."""
    with tempfile.NamedTemporaryFile(suffix=".png", delete=True) as tmp:
        img.save(tmp.name, format="PNG")
        cmd = ["tesseract", tmp.name, "stdout", "-l", languages, "--psm", "6", "tsv"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Tesseract failed: {proc.stderr.strip()[:200]}")

    words: list[dict[str, Any]] = []
    confs: list[float] = []
    lines_map: dict[tuple[int, int, int], list[str]] = {}

    reader = csv.DictReader(io.StringIO(proc.stdout), delimiter="\t")
    for row in reader:
        txt = (row.get("text") or "").strip()
        if not txt:
            continue
        try:
            conf = float(row.get("conf") or -1)
        except ValueError:
            conf = -1.0
        if conf < 0:
            continue
        confs.append(conf)
        x = int(row.get("left") or 0)
        y = int(row.get("top") or 0)
        w = int(row.get("width") or 0)
        h = int(row.get("height") or 0)
        line_key = (int(row.get("block_num") or 0), int(row.get("par_num") or 0), int(row.get("line_num") or 0))
        lines_map.setdefault(line_key, []).append(txt)
        words.append({
            "text": txt,
            "confidence": round(conf, 2),
            "bbox": [x, y, x + w, y + h],
        })

    full_text = "\n".join(" ".join(ws) for ws in lines_map.values())
    avg_conf = round(sum(confs) / len(confs), 2) if confs else 0.0
    return full_text, avg_conf, words


def run_ocr_for_files(
    *,
    case_id: str,
    evidence_folder_path: str,
    file_ids: list[str],
    user: dict[str, Any],
    languages: str = "eng+tam",
    min_confidence: float | None = None,
) -> list[dict[str, Any]]:
    """Execute page-by-page local OCR ONLY when initiated by IO (FR-6.2)."""
    root = Path(evidence_folder_path).resolve()
    results: list[dict[str, Any]] = []

    with get_conn() as conn:
        with conn.cursor() as cur:
            if min_confidence is None:
                cur.execute("SELECT value_json FROM system_settings WHERE key = 'ocr_min_confidence'")
                srow = cur.fetchone()
                min_confidence = float(srow["value_json"]) if srow else 80.0

            for fid in file_ids:
                cur.execute("SELECT * FROM case_files WHERE id = %s AND case_id = %s", (fid, case_id))
                cf = cur.fetchone()
                if not cf:
                    continue
                fpath = (root / cf["rel_path"]).resolve()
                fname = cf["file_name"]

                # TOCTOU Defense: re-verify raw bytes SHA-256 before OCR read
                current_sha, _ = sha256_file_readonly(fpath)
                if current_sha != cf["sha256_raw"]:
                    cur.execute(
                        """
                        UPDATE case_files
                           SET status = 'TAMPER_WARNING', last_verified_sha256 = %s,
                               last_verified_at = now(), hash_verified_at_ocr = FALSE, updated_at = now()
                         WHERE id = %s
                        """,
                        (current_sha, fid),
                    )
                    write_audit_event(
                        event_type="FILE_INTEGRITY_MISMATCH",
                        user=user,
                        case_id=case_id,
                        source_file_ref=f"{fname} (OCR phase)",
                        conn=conn,
                    )
                    results.append({"file_id": fid, "file_name": fname, "status": "TAMPER_WARNING"})
                    continue

                write_audit_event(
                    event_type="OCR_RUN_START",
                    user=user,
                    case_id=case_id,
                    source_file_ref=f"{fname} sha256:{current_sha}",
                    details={"languages": languages, "min_confidence": min_confidence},
                    conn=conn,
                )

                cur.execute("DELETE FROM ocr_pages WHERE case_file_id = %s", (fid,))
                cur.execute("DELETE FROM document_chunks WHERE case_file_id = %s AND is_ocr = TRUE", (fid,))

                pages_images: list[tuple[int, Image.Image]] = []
                if fpath.suffix.lower() == ".pdf":
                    pdf_doc = fitz.open(str(fpath))
                    try:
                        for idx in range(len(pdf_doc)):
                            pix = pdf_doc[idx].get_pixmap(dpi=250)
                            img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
                            pages_images.append((idx + 1, img))
                    finally:
                        pdf_doc.close()
                else:
                    pages_images.append((1, Image.open(str(fpath)).convert("RGB")))

                extract_dir = OUTPUTS_DIR / case_id / "ocr_extracts" / fid
                extract_dir.mkdir(parents=True, exist_ok=True)
                any_flagged = False
                page_summaries: list[dict[str, Any]] = []

                for page_no, img in pages_images:
                    text, avg_conf, words = _run_tesseract_tsv(img, languages=languages)
                    needs_review = avg_conf < min_confidence or any(w["confidence"] < min_confidence for w in words)
                    if needs_review:
                        any_flagged = True

                    # FR-6.3: Separate managed file explicitly labelled "processed extract (OCR)"
                    extract_rel = f"{case_id}/ocr_extracts/{fid}/page_{page_no}.json"
                    extract_payload = {
                        "output_label": "processed extract (OCR)",
                        "source_file_name": fname,
                        "source_sha256": current_sha,
                        "page_no": page_no,
                        "languages": languages,
                        "page_confidence": avg_conf,
                        "extracted_text": text,
                    }
                    (OUTPUTS_DIR / extract_rel).write_text(
                        json.dumps(extract_payload, indent=2, ensure_ascii=False),
                        encoding="utf-8",
                    )

                    cur.execute(
                        """
                        INSERT INTO ocr_pages
                          (case_id, case_file_id, page_no, engine_name, languages_used,
                           page_confidence, extracted_text, output_label, extract_rel_path, needs_review)
                        VALUES (%s, %s, %s, 'tesseract-5', %s, %s, %s, 'processed extract (OCR)', %s, %s)
                        RETURNING id
                        """,
                        (case_id, fid, page_no, languages, avg_conf, text, extract_rel, needs_review),
                    )
                    ocr_page_id = cur.fetchone()["id"]

                    # Store line/field segments below threshold as FLAGGED (FR-6.4)
                    low_words = [w for w in words if w["confidence"] < min_confidence]
                    for idx_w, w in enumerate(low_words[:50], start=1):
                        cur.execute(
                            """
                            INSERT INTO ocr_fields
                              (ocr_page_id, case_id, case_file_id, field_name, raw_value,
                               confidence, bbox_json, review_status)
                            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, 'FLAGGED')
                            """,
                            (ocr_page_id, case_id, fid, f"token_p{page_no}_{idx_w}", w["text"], w["confidence"], json.dumps(w["bbox"])),
                        )

                    # Store page chunk — gate low-confidence pages out of trusted search until reviewed (FR-6.4)
                    if text.strip():
                        cur.execute(
                            """
                            INSERT INTO document_chunks
                              (case_id, case_file_id, source_page_no, chunk_index, content_text,
                               is_ocr, ocr_confidence, ocr_review_ok)
                            VALUES (%s, %s, %s, %s, %s, TRUE, %s, %s)
                            """,
                            (case_id, fid, page_no, page_no, text, avg_conf, not needs_review),
                        )

                    page_summaries.append({
                        "page_no": page_no,
                        "page_confidence": avg_conf,
                        "needs_review": needs_review,
                        "flagged_tokens": len(low_words),
                        "output_label": "processed extract (OCR)",
                    })

                new_status = "OCR_PENDING_REVIEW" if any_flagged else "OCR_APPROVED"
                cur.execute(
                    """
                    UPDATE case_files
                       SET status = %s::file_status,
                           page_count = %s,
                           hash_verified_at_ocr = TRUE,
                           last_verified_sha256 = %s,
                           last_verified_at = now(),
                           updated_at = now()
                     WHERE id = %s
                    """,
                    (new_status, len(pages_images), current_sha, fid),
                )
                write_audit_event(
                    event_type="OCR_RUN_COMPLETE",
                    user=user,
                    case_id=case_id,
                    source_file_ref=f"{fname} sha256:{current_sha}",
                    details={"pages": len(pages_images), "status": new_status},
                    conn=conn,
                )
                results.append({
                    "file_id": fid,
                    "file_name": fname,
                    "status": new_status,
                    "pages": page_summaries,
                    "hash_verified_at_ocr": True,
                })
    return results


def get_ocr_pages(case_id: str, file_id: str) -> list[dict[str, Any]]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM ocr_pages WHERE case_id = %s AND case_file_id = %s ORDER BY page_no ASC",
                (case_id, file_id),
            )
            pages = cur.fetchall()
            for p in pages:
                cur.execute(
                    "SELECT * FROM ocr_fields WHERE ocr_page_id = %s ORDER BY confidence ASC",
                    (p["id"],),
                )
                p["flagged_fields"] = cur.fetchall()
            return pages


def review_ocr_field(
    *,
    case_id: str,
    field_id: str,
    action: str,
    user: dict[str, Any],
    verified_value: str | None = None,
    review_note: str | None = None,
) -> dict[str, Any]:
    """Approve or edit a flagged OCR field; once no FLAGGED fields remain on a page, unlock chunk for analysis."""
    new_status = "APPROVED" if action == "APPROVE" else "EDITED"
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE ocr_fields
                   SET review_status = %s::ocr_review_status,
                       verified_value = CASE WHEN %s = 'EDITED' THEN %s ELSE raw_value END,
                       reviewed_by = %s,
                       reviewed_at = now(),
                       review_note = %s
                 WHERE id = %s AND case_id = %s
                 RETURNING *
                """,
                (new_status, new_status, verified_value, user["id"], review_note, field_id, case_id),
            )
            field = cur.fetchone()
            if not field:
                raise ValueError("OCR field not found.")

            cur.execute(
                "SELECT COUNT(*) AS cnt FROM ocr_fields WHERE ocr_page_id = %s AND review_status = 'FLAGGED'",
                (field["ocr_page_id"],),
            )
            remaining = cur.fetchone()["cnt"]
            if remaining == 0:
                cur.execute("UPDATE ocr_pages SET needs_review = FALSE WHERE id = %s RETURNING case_file_id, page_no", (field["ocr_page_id"],))
                pg = cur.fetchone()
                cur.execute(
                    "UPDATE document_chunks SET ocr_review_ok = TRUE WHERE case_file_id = %s AND source_page_no = %s",
                    (pg["case_file_id"], pg["page_no"]),
                )
                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM ocr_pages WHERE case_file_id = %s AND needs_review = TRUE",
                    (pg["case_file_id"],),
                )
                if cur.fetchone()["cnt"] == 0:
                    cur.execute("UPDATE case_files SET status = 'OCR_APPROVED', updated_at = now() WHERE id = %s", (pg["case_file_id"],))

            write_audit_event(
                event_type="OCR_FIELD_REVIEW",
                user=user,
                case_id=case_id,
                details={"field_id": field_id, "action": action, "remaining_flagged_on_page": remaining},
                conn=conn,
            )
    return field
