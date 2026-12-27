"""Full multi-format parsers (CDR/IPDR/CAF/Bank/PDF/Text), COPY bulk load, resumable jobs & entity linker."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

import fitz  # pymupdf
import openpyxl
import yaml

from .config import OUTPUTS_DIR
from .db import get_conn
from .normalizers import normalize_phone_e164, parse_timestamp_to_utc, sha256_file_readonly
from .security import write_audit_event

IGNORED_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}
PROFILES_DIR = Path(__file__).resolve().parent / "bank_profiles"

CDR_KEYWORDS = {"calling", "called", "a-party", "b-party", "msisdn", "imei", "imsi", "cgi", "cell id", "tower", "duration"}
IPDR_KEYWORDS = {"source ip", "src ip", "src_ip", "dest ip", "destination ip", "dst_ip", "public ip", "nat", "source port", "session start", "data volume"}
CAF_KEYWORDS = {"subscriber", "father", "spouse", "iccid", "activation date", "dob", "id type", "id number", "circle", "operator"}
BANK_KEYWORDS = {"narration", "particulars", "debit", "credit", "balance", "withdrawal", "deposit", "upi", "utr", "neft", "imps", "remarks"}

_UPI_REF_RE = re.compile(r"\b(\d{10,16}|NEFT\w+|IMPS\w+|ATM\w+|UTR\w+)\b", re.I)
_EMAIL_OR_UPI_RE = re.compile(r"\b[A-Za-z0-9._-]{3,}@[A-Za-z0-9._-]+\b")


def _norm_header(h: str) -> str:
    return re.sub(r"\s+", " ", str(h or "").strip().lower().replace("_", " "))


def _load_bank_profiles() -> list[dict[str, Any]]:
    profiles = []
    if PROFILES_DIR.exists():
        for pf in sorted(PROFILES_DIR.glob("*.yaml")):
            profiles.append(yaml.safe_load(pf.read_text(encoding="utf-8")))
    return profiles


def _parse_ip(val: str | None) -> str | None:
    if not val:
        return None
    cleaned = val.strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _parse_int(val: str | None) -> int | None:
    if not val:
        return None
    cleaned = re.sub(r"[,\s]", "", val.strip())
    if not cleaned:
        return None
    try:
        return int(float(cleaned))
    except ValueError:
        return None


def _parse_decimal(val: str | None) -> Decimal | None:
    if not val:
        return None
    cleaned = re.sub(r"[₹,\s]", "", str(val).strip())
    if not cleaned or cleaned in {"-", "NA", "N/A"}:
        return None
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return None


def _detect_format_magic(path: Path) -> tuple[str, int | None]:
    ext = path.suffix.lower()
    with open(path, "rb") as fh:
        head = fh.read(16)
    if head.startswith(b"%PDF") or ext == ".pdf":
        try:
            doc = fitz.open(str(path))
            page_count = len(doc)
            has_text = sum(1 for p in doc if len(p.get_text("text").strip()) >= 25)
            doc.close()
            if has_text == 0:
                return "PDF_SCANNED", page_count
            if has_text < page_count:
                return "PDF_MIXED", page_count
            return "PDF_NATIVE", page_count
        except Exception:
            return "PDF_SCANNED", None
    if head.startswith(b"PK\x03\x04") and ext == ".xlsx":
        return "XLSX", None
    if ext == ".xls":
        return "XLS", None
    if ext == ".csv":
        return "CSV", None
    if ext == ".tsv":
        return "TSV", None
    if ext == ".txt":
        return "TEXT", None
    if head.startswith(b"\x89PNG") or head.startswith(b"\xff\xd8\xff") or ext in {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp"}:
        return "IMAGE", 1
    return "UNSUPPORTED", None


def _extract_sample_lines(path: Path, fmt: str) -> list[str]:
    if fmt in {"CSV", "TSV", "TEXT"}:
        lines: list[str] = []
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            for _ in range(40):
                line = fh.readline()
                if not line:
                    break
                lines.append(line.strip())
        return lines
    if fmt == "XLSX":
        wb = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
        ws = wb.active
        lines = []
        for idx, row in enumerate(ws.iter_rows(values_only=True)):
            if idx >= 40:
                break
            lines.append(",".join("" if v is None else str(v) for v in row))
        wb.close()
        return lines
    if fmt in {"PDF_NATIVE", "PDF_MIXED"}:
        doc = fitz.open(str(path))
        txt = doc[0].get_text("text") if len(doc) else ""
        doc.close()
        return [l.strip() for l in txt.splitlines()[:40] if l.strip()]
    return []


def _classify_lines(sample_lines: list[str]) -> tuple[str, float, int | None, dict[str, str]]:
    best_idx, best_type, best_score = None, "OTHER", 0
    for idx, line in enumerate(sample_lines[:40]):
        low = _norm_header(line)
        scores = {
            "CDR": sum(1 for kw in CDR_KEYWORDS if kw in low),
            "IPDR": sum(1 for kw in IPDR_KEYWORDS if kw in low),
            "CAF": sum(1 for kw in CAF_KEYWORDS if kw in low),
            "BANK_STATEMENT": sum(1 for kw in BANK_KEYWORDS if kw in low),
        }
        rtype, sc = max(scores.items(), key=lambda x: x[1])
        if sc > best_score:
            best_score, best_type, best_idx = sc, rtype, idx
    # For text PDFs where fields span multiple lines (e.g. CAF)
    if best_score < 2:
        joined = _norm_header(" ".join(sample_lines))
        scores = {
            "CAF": sum(1 for kw in CAF_KEYWORDS if kw in joined),
            "BANK_STATEMENT": sum(1 for kw in BANK_KEYWORDS if kw in joined),
            "IPDR": sum(1 for kw in IPDR_KEYWORDS if kw in joined),
            "CDR": sum(1 for kw in CDR_KEYWORDS if kw in joined),
        }
        rtype, sc = max(scores.items(), key=lambda x: x[1])
        if sc >= 3:
            best_type, best_score, best_idx = rtype, sc, 0

    meta: dict[str, str] = {}
    if best_idx and best_idx > 0:
        for line in sample_lines[:best_idx]:
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()
    conf = min(0.99, round(best_score / 5.0, 2)) if best_score >= 2 else 0.25
    return (best_type if best_score >= 2 else "OTHER"), conf, (best_idx + 1 if best_idx is not None else None), meta


def _read_tabular_rows(path: Path, fmt: str) -> list[list[str]]:
    if fmt == "CSV":
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        return list(csv.reader(io.StringIO(raw)))
    if fmt == "TSV":
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        return list(csv.reader(io.StringIO(raw), delimiter="\t"))
    if fmt == "XLSX":
        wb = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
        ws = wb.active
        rows = [[("" if v is None else str(v)) for v in r] for r in ws.iter_rows(values_only=True)]
        wb.close()
        return rows
    return []


def _find_col(headers: list[str], candidates: tuple[str, ...] | list[str]) -> int | None:
    normed = [_norm_header(h) for h in headers]
    for cand in candidates:
        c = _norm_header(cand)
        for idx, h in enumerate(normed):
            if c in h:
                return idx
    return None


def _index_entity(
    cur: Any,
    *,
    owner_user_id: str,
    case_id: str,
    case_file_id: str,
    source_table: str,
    source_row_no: int | None,
    source_page_no: int | None,
    entity_type: str,
    norm_val: str | None,
    display_val: str | None,
    role_hint: str,
) -> None:
    if not norm_val:
        return
    cur.execute(
        """
        INSERT INTO case_entities
          (owner_user_id, case_id, case_file_id, source_table, source_row_no, source_page_no,
           entity_type, normalized_value, display_value, role_hint)
        VALUES (%s, %s, %s, %s, %s, %s, %s::entity_type, %s, %s, %s)
        """,
        (owner_user_id, case_id, case_file_id, source_table, source_row_no, source_page_no,
         entity_type, norm_val, display_val or norm_val, role_hint),
    )


def scan_folder_full(case_id: str, folder_path: str, user: dict[str, Any]) -> list[dict[str, Any]]:
    root = Path(folder_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError("Assigned evidence folder does not exist or is inaccessible.")

    results: list[dict[str, Any]] = []
    with get_conn() as conn:
        with conn.cursor() as cur:
            for dirpath, _, filenames in os.walk(root):
                current_dir = Path(dirpath).resolve()
                if current_dir == OUTPUTS_DIR or OUTPUTS_DIR in current_dir.parents:
                    continue
                for fname in sorted(filenames):
                    if fname in IGNORED_FILES:
                        continue
                    fpath = (current_dir / fname).resolve()
                    rel_path = str(fpath.relative_to(root))
                    fmt, page_count = _detect_format_magic(fpath)
                    try:
                        sha_hex, size_bytes = sha256_file_readonly(fpath)
                    except OSError as exc:
                        cur.execute(
                            """
                            INSERT INTO case_files
                              (case_id, rel_path, file_name, extension, size_bytes, sha256_raw,
                               detected_format, detected_record_type, status, skip_reason)
                            VALUES (%s, %s, %s, %s, 0, %s, 'UNSUPPORTED', 'UNSUPPORTED', 'UNREADABLE', %s)
                            ON CONFLICT (case_id, rel_path) DO UPDATE SET status = 'UNREADABLE', skip_reason = EXCLUDED.skip_reason, updated_at = now()
                            RETURNING *
                            """,
                            (case_id, rel_path, fname, fpath.suffix.lower(), "0" * 64, type(exc).__name__),
                        )
                        results.append(cur.fetchone())
                        continue

                    sample = _extract_sample_lines(fpath, fmt)
                    rec_type, conf, header_row_no, meta = _classify_lines(sample)
                    tz_hint, tz_assumed = "Asia/Kolkata", True
                    for mk, mv in meta.items():
                        if "timezone" in mk.lower() or "tz" in mk.lower():
                            if "utc" in mv.lower():
                                tz_hint, tz_assumed = "UTC", False
                            elif "ist" in mv.lower() or "kolkata" in mv.lower():
                                tz_hint, tz_assumed = "Asia/Kolkata", False

                    if fmt == "UNSUPPORTED":
                        fstatus, skip_reason = "UNSUPPORTED", f"Unsupported format ({fpath.suffix.lower() or 'unknown'})"
                    elif fmt in {"PDF_SCANNED", "IMAGE"}:
                        fstatus, skip_reason = "NEEDS_OCR", None
                    else:
                        fstatus, skip_reason = "READY", None

                    cur.execute("SELECT sha256_raw FROM case_files WHERE case_id = %s AND rel_path = %s", (case_id, rel_path))
                    existing = cur.fetchone()
                    if existing and existing["sha256_raw"] != sha_hex:
                        fstatus = "TAMPER_WARNING"
                        write_audit_event(
                            event_type="FILE_INTEGRITY_MISMATCH",
                            user=user,
                            case_id=case_id,
                            source_file_ref=f"{fname} (rescan mismatch)",
                            conn=conn,
                        )

                    cur.execute(
                        """
                        INSERT INTO case_files
                          (case_id, rel_path, file_name, extension, size_bytes, sha256_raw,
                           last_verified_sha256, last_verified_at, detected_format, detected_record_type,
                           detection_confidence, page_count, header_row_no, source_metadata_json,
                           source_timezone, tz_assumed_flag, status, skip_reason)
                        VALUES
                          (%s, %s, %s, %s, %s, %s, %s, now(), %s::file_format, %s::record_type,
                           %s, %s, %s, %s::jsonb, %s, %s, %s::file_status, %s)
                        ON CONFLICT (case_id, rel_path) DO UPDATE SET
                          size_bytes = EXCLUDED.size_bytes,
                          last_verified_sha256 = EXCLUDED.last_verified_sha256,
                          last_verified_at = now(),
                          detected_format = EXCLUDED.detected_format,
                          detected_record_type = EXCLUDED.detected_record_type,
                          detection_confidence = EXCLUDED.detection_confidence,
                          page_count = EXCLUDED.page_count,
                          header_row_no = EXCLUDED.header_row_no,
                          source_metadata_json = EXCLUDED.source_metadata_json,
                          status = CASE WHEN EXCLUDED.status = 'TAMPER_WARNING' THEN 'TAMPER_WARNING'::file_status
                                        WHEN case_files.status IN ('PARSED', 'PARTIAL_ERROR', 'OCR_APPROVED', 'OCR_PENDING_REVIEW') THEN case_files.status
                                        ELSE EXCLUDED.status END,
                          skip_reason = EXCLUDED.skip_reason,
                          updated_at = now()
                        RETURNING *
                        """,
                        (
                            case_id, rel_path, fname, fpath.suffix.lower(), size_bytes, sha_hex, sha_hex,
                            fmt, rec_type, conf, page_count, header_row_no, json.dumps(meta),
                            tz_hint, tz_assumed, fstatus, skip_reason,
                        ),
                    )
                    results.append(cur.fetchone())

            cur.execute("UPDATE cases SET last_activity_at = now(), updated_at = now() WHERE id = %s", (case_id,))
            write_audit_event(event_type="FILE_SCAN", user=user, case_id=case_id, details={"files_found": len(results)}, conn=conn)
    return results


def parse_files_with_job(
    *,
    case_id: str,
    evidence_folder_path: str,
    file_ids: list[str],
    user: dict[str, Any],
    source_timezones: dict[str, str] | None = None,
    existing_job_id: str | None = None,
) -> dict[str, Any]:
    """Parse CDR/IPDR/CAF/Bank/PDF/Text files with resumable job tracking + entity indexing."""
    root = Path(evidence_folder_path).resolve()
    bank_profiles = _load_bank_profiles()
    summaries: list[dict[str, Any]] = []

    with get_conn() as conn:
        with conn.cursor() as cur:
            if existing_job_id:
                job_id = existing_job_id
                cur.execute("UPDATE import_jobs SET status = 'IN_PROGRESS', started_at = now(), updated_at = now() WHERE id = %s", (job_id,))
                write_audit_event(event_type="JOB_RESUMED", user=user, case_id=case_id, details={"job_id": job_id}, conn=conn)
            else:
                cur.execute(
                    """
                    INSERT INTO import_jobs (case_id, requested_by, job_type, status, total_items, started_at)
                    VALUES (%s, %s, 'PARSE_FILE', 'IN_PROGRESS', %s, now())
                    RETURNING id
                    """,
                    (case_id, user["id"], len(file_ids)),
                )
                job_id = str(cur.fetchone()["id"])
                for fid in file_ids:
                    cur.execute(
                        "INSERT INTO job_items (job_id, case_file_id, status) VALUES (%s, %s, 'QUEUED')",
                        (job_id, fid),
                    )

            completed = failed = 0
            for fid in file_ids:
                cur.execute("SELECT * FROM case_files WHERE id = %s AND case_id = %s", (fid, case_id))
                cf = cur.fetchone()
                if not cf:
                    continue

                cur.execute("UPDATE job_items SET status = 'IN_PROGRESS', attempts = attempts + 1, started_at = now() WHERE job_id = %s AND case_file_id = %s", (job_id, fid))
                fpath = (root / cf["rel_path"]).resolve()
                fname = cf["file_name"]
                src_tz = (source_timezones or {}).get(fid) or cf["source_timezone"] or "Asia/Kolkata"
                tz_assumed = False if (source_timezones and fid in source_timezones) else cf["tz_assumed_flag"]

                # TOCTOU SHA-256 re-verification
                try:
                    current_sha, _ = sha256_file_readonly(fpath)
                except OSError as exc:
                    failed += 1
                    cur.execute("UPDATE case_files SET status = 'UNREADABLE', skip_reason = %s WHERE id = %s", (type(exc).__name__, fid))
                    cur.execute("UPDATE job_items SET status = 'FAILED', error_message = %s WHERE job_id = %s AND case_file_id = %s", (type(exc).__name__, job_id, fid))
                    summaries.append({"file_id": fid, "file_name": fname, "status": "UNREADABLE"})
                    continue

                if current_sha != cf["sha256_raw"]:
                    failed += 1
                    cur.execute("UPDATE case_files SET status = 'TAMPER_WARNING', hash_verified_at_parse = FALSE, last_verified_sha256 = %s WHERE id = %s", (current_sha, fid))
                    cur.execute("UPDATE job_items SET status = 'FAILED', error_message = 'SHA-256 tamper mismatch' WHERE job_id = %s AND case_file_id = %s", (job_id, fid))
                    write_audit_event(event_type="FILE_INTEGRITY_MISMATCH", user=user, case_id=case_id, source_file_ref=fname, conn=conn)
                    summaries.append({"file_id": fid, "file_name": fname, "status": "TAMPER_WARNING"})
                    continue

                rec_type = cf["effective_record_type"]
                fmt = cf["detected_format"]
                rows_read = rows_accepted = rows_rejected = 0
                warnings: list[str] = []
                if tz_assumed:
                    warnings.append(f"Source timezone assumed as {src_tz}; confirm with operator export.")

                # Clean previous rows for idempotent re-parse
                cur.execute("DELETE FROM case_entities WHERE case_file_id = %s", (fid,))
                cur.execute("DELETE FROM import_rejections WHERE case_file_id = %s", (fid,))
                if rec_type == "CDR":
                    cur.execute("DELETE FROM cdr_records WHERE case_file_id = %s", (fid,))
                elif rec_type == "IPDR":
                    cur.execute("DELETE FROM ipdr_records WHERE case_file_id = %s", (fid,))
                elif rec_type == "CAF":
                    cur.execute("DELETE FROM caf_records WHERE case_file_id = %s", (fid,))
                elif rec_type == "BANK_STATEMENT":
                    cur.execute("DELETE FROM bank_transactions WHERE case_file_id = %s", (fid,))
                else:
                    cur.execute("DELETE FROM document_chunks WHERE case_file_id = %s AND is_ocr = FALSE", (fid,))

                write_audit_event(event_type="PARSE_START", user=user, case_id=case_id, source_file_ref=f"{fname} sha256:{current_sha}", details={"record_type": rec_type, "tz": src_tz}, conn=conn)

                if fmt in {"PDF_NATIVE", "PDF_MIXED"} and rec_type in {"CAF", "OTHER"}:
                    doc = fitz.open(str(fpath))
                    for p_idx in range(len(doc)):
                        txt = doc[p_idx].get_text("text").strip()
                        if not txt:
                            continue
                        rows_read += 1
                        cur.execute(
                            """
                            INSERT INTO document_chunks (case_id, case_file_id, source_page_no, chunk_index, content_text, is_ocr, ocr_review_ok)
                            VALUES (%s, %s, %s, %s, %s, FALSE, TRUE)
                            """,
                            (case_id, fid, p_idx + 1, p_idx + 1, txt),
                        )
                        if rec_type == "CAF":
                            def _ex(label: str) -> str | None:
                                m = re.search(rf"(?:{label})\s*[:\-]\s*(.+)", txt, re.I)
                                return m.group(1).strip() if m else None
                            ph = _ex("mobile|msisdn|phone|number")
                            pnorm = normalize_phone_e164(ph)
                            name = _ex("subscriber name|name")
                            imei = _ex("imei")
                            cur.execute(
                                """
                                INSERT INTO caf_records
                                  (case_id, case_file_id, source_page_no, phone_number, phone_norm, name,
                                   father_spouse_name, address, id_type, id_number, sim_iccid, imei_at_activation,
                                   operator, circle, raw_row_json)
                                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                                """,
                                (case_id, fid, p_idx + 1, ph, pnorm, name, _ex("father|spouse"),
                                 _ex("address"), _ex("id type|poi"), _ex("id number|id no"), _ex("iccid|sim"),
                                 imei, _ex("operator"), _ex("circle"), json.dumps({"page": p_idx + 1, "text": txt[:2000]})),
                            )
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="caf_records", source_row_no=None, source_page_no=p_idx + 1, entity_type="PHONE", norm_val=pnorm, display_val=ph, role_hint="caf_subscriber")
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="caf_records", source_row_no=None, source_page_no=p_idx + 1, entity_type="IMEI", norm_val=imei, display_val=imei, role_hint="caf_imei")
                            if name:
                                _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="caf_records", source_row_no=None, source_page_no=p_idx + 1, entity_type="NAME", norm_val=name.lower().strip(), display_val=name, role_hint="caf_subscriber")
                        rows_accepted += 1
                    doc.close()

                elif fmt in {"CSV", "TSV", "XLSX"}:
                    all_rows = _read_tabular_rows(fpath, fmt)
                    h_1idx = cf["header_row_no"] or 1
                    h_idx = h_1idx - 1
                    headers = all_rows[h_idx] if h_idx < len(all_rows) else []
                    data_rows = all_rows[h_idx + 1 :]

                    if rec_type == "CDR":
                        c_a = _find_col(headers, ("calling", "a-party", "a party"))
                        c_b = _find_col(headers, ("called", "b-party", "b party"))
                        c_dt = _find_col(headers, ("date time", "datetime", "date/time", "date"))
                        c_dur = _find_col(headers, ("duration", "dur"))
                        c_type = _find_col(headers, ("call type", "type"))
                        c_imei = _find_col(headers, ("imei",))
                        c_imsi = _find_col(headers, ("imsi",))
                        c_cell = _find_col(headers, ("cell id", "cgi", "cell"))
                        c_tower = _find_col(headers, ("tower", "location", "address"))

                        seen_entities: set[tuple[str, str]] = set()
                        copy_buf: list[tuple[Any, ...]] = []
                        for offset, row in enumerate(data_rows, start=1):
                            if not any(str(x).strip() for x in row):
                                continue
                            src_row_no = h_1idx + offset
                            rows_read += 1
                            g = lambda i: row[i].strip() if i is not None and i < len(row) else None
                            ra, rb, rdt, rdur = g(c_a), g(c_b), g(c_dt), g(c_dur)
                            na, nb = normalize_phone_e164(ra), normalize_phone_e164(rb)
                            utc_ts = parse_timestamp_to_utc(rdt, src_tz)
                            dur = _parse_int(rdur) if rdur else None
                            reasons = []
                            if not na and not nb:
                                reasons.append("Missing valid phone number")
                            elif ra and not na:
                                reasons.append("Invalid calling number")
                            if not utc_ts:
                                reasons.append("Unparseable date/time")
                            if rdur and dur is None:
                                reasons.append("Non-numeric duration")
                            if reasons:
                                rows_rejected += 1
                                cur.execute("INSERT INTO import_rejections (case_id, case_file_id, source_row_no, raw_content, rejection_reason) VALUES (%s,%s,%s,%s,%s)", (case_id, fid, src_row_no, ",".join(row), "; ".join(reasons)))
                                continue
                            ctype = g(c_type) or ""
                            imei, imsi = g(c_imei), g(c_imsi)
                            copy_buf.append((
                                case_id, fid, src_row_no, ra, na, rb, nb, rdt, utc_ts, dur,
                                ctype or None, ("forward" in ctype.lower()), imei, imsi,
                                g(c_cell), g(c_tower), json.dumps({headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))}),
                            ))
                            for et, nv, dv, rh in [("PHONE", na, ra, "calling_party"), ("PHONE", nb, rb, "called_party"), ("IMEI", imei, imei, "cdr_imei")]:
                                if nv and (et, nv) not in seen_entities:
                                    seen_entities.add((et, nv))
                                    _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="cdr_records", source_row_no=src_row_no, source_page_no=None, entity_type=et, norm_val=nv, display_val=dv, role_hint=rh)
                            rows_accepted += 1

                        # Fast PostgreSQL COPY ingest (handles 100k+ rows in seconds!)
                        if copy_buf:
                            with cur.copy(
                                """
                                COPY cdr_records (
                                  case_id, case_file_id, source_row_no, calling_number, calling_norm,
                                  called_number, called_norm, raw_ts_text, call_ts, duration_sec,
                                  call_type, is_forwarded, imei, imsi, cell_id, tower_location, raw_row_json
                                ) FROM STDIN
                                """
                            ) as cp:
                                for tup in copy_buf:
                                    cp.write_row(tup)

                    elif rec_type == "IPDR":
                        c_sub = _find_col(headers, ("subscriber", "msisdn", "mobile", "phone"))
                        c_sip = _find_col(headers, ("source ip", "src ip", "src_ip"))
                        c_dip = _find_col(headers, ("dest ip", "destination ip", "dst_ip"))
                        c_sport = _find_col(headers, ("source port", "src port", "src_port"))
                        c_dport = _find_col(headers, ("dest port", "destination port", "dst_port"))
                        c_ss = _find_col(headers, ("session start", "start time", "start"))
                        c_se = _find_col(headers, ("session end", "end time", "end"))
                        c_vol = _find_col(headers, ("volume", "bytes", "data"))
                        c_pub = _find_col(headers, ("public ip", "nat ip", "translated ip"))
                        c_nat = _find_col(headers, ("nat",))
                        for offset, row in enumerate(data_rows, start=1):
                            if not any(str(x).strip() for x in row):
                                continue
                            src_row_no = h_1idx + offset
                            rows_read += 1
                            g = lambda i: row[i].strip() if i is not None and i < len(row) else None
                            sip, dip, pub = _parse_ip(g(c_sip)), _parse_ip(g(c_dip)), _parse_ip(g(c_pub))
                            rss, rse = g(c_ss), g(c_se)
                            ss, se = parse_timestamp_to_utc(rss, src_tz), parse_timestamp_to_utc(rse, src_tz)
                            if not sip and not pub:
                                rows_rejected += 1
                                cur.execute("INSERT INTO import_rejections (case_id, case_file_id, source_row_no, raw_content, rejection_reason) VALUES (%s,%s,%s,%s,%s)", (case_id, fid, src_row_no, ",".join(row), "No valid source/public IP"))
                                continue
                            sub_raw = g(c_sub)
                            sub_norm = normalize_phone_e164(sub_raw)
                            cur.execute(
                                """
                                INSERT INTO ipdr_records
                                  (case_id, case_file_id, source_row_no, subscriber_num, subscriber_norm,
                                   source_ip, dest_ip, source_port, dest_port, raw_session_start, raw_session_end,
                                   session_start, session_end, data_volume_bytes, public_ip, nat_details, raw_row_json)
                                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                                """,
                                (case_id, fid, src_row_no, sub_raw, sub_norm, sip, dip, _parse_int(g(c_sport)), _parse_int(g(c_dport)),
                                 rss, rse, ss, se, _parse_int(g(c_vol)), pub, g(c_nat),
                                 json.dumps({headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))})),
                            )
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="ipdr_records", source_row_no=src_row_no, source_page_no=None, entity_type="IP_ADDRESS", norm_val=(pub or sip), display_val=(pub or sip), role_hint="public_ip" if pub else "src_ip")
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="ipdr_records", source_row_no=src_row_no, source_page_no=None, entity_type="PHONE", norm_val=sub_norm, display_val=sub_raw, role_hint="ipdr_subscriber")
                            rows_accepted += 1

                    elif rec_type == "CAF":
                        c_ph = _find_col(headers, ("mobile", "msisdn", "phone"))
                        c_nm = _find_col(headers, ("name", "subscriber"))
                        c_fa = _find_col(headers, ("father", "spouse"))
                        c_dob = _find_col(headers, ("dob", "birth"))
                        c_addr = _find_col(headers, ("address",))
                        c_idt = _find_col(headers, ("id type", "poi"))
                        c_idn = _find_col(headers, ("id number", "id no", "aadhaar", "pan"))
                        c_sim = _find_col(headers, ("iccid", "sim"))
                        c_imei = _find_col(headers, ("imei",))
                        c_act = _find_col(headers, ("activation",))
                        c_op = _find_col(headers, ("operator", "provider"))
                        c_cir = _find_col(headers, ("circle", "state"))
                        for offset, row in enumerate(data_rows, start=1):
                            if not any(str(x).strip() for x in row):
                                continue
                            src_row_no = h_1idx + offset
                            rows_read += 1
                            g = lambda i: row[i].strip() if i is not None and i < len(row) else None
                            ph = g(c_ph)
                            pnorm = normalize_phone_e164(ph)
                            nm = g(c_nm)
                            dob_dt = parse_timestamp_to_utc(g(c_dob), src_tz)
                            act_dt = parse_timestamp_to_utc(g(c_act), src_tz)
                            cur.execute(
                                """
                                INSERT INTO caf_records
                                  (case_id, case_file_id, source_row_no, phone_number, phone_norm, name,
                                   father_spouse_name, dob, address, id_type, id_number, sim_iccid,
                                   imei_at_activation, activation_date, operator, circle, raw_row_json)
                                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                                """,
                                (case_id, fid, src_row_no, ph, pnorm, nm, g(c_fa), dob_dt.date() if dob_dt else None,
                                 g(c_addr), g(c_idt), g(c_idn), g(c_sim), g(c_imei), act_dt.date() if act_dt else None,
                                 g(c_op), g(c_cir), json.dumps({headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))})),
                            )
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="caf_records", source_row_no=src_row_no, source_page_no=None, entity_type="PHONE", norm_val=pnorm, display_val=ph, role_hint="caf_subscriber")
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="caf_records", source_row_no=src_row_no, source_page_no=None, entity_type="IMEI", norm_val=g(c_imei), display_val=g(c_imei), role_hint="caf_imei")
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="caf_records", source_row_no=src_row_no, source_page_no=None, entity_type="ID_NUMBER", norm_val=g(c_idn).upper() if g(c_idn) else None, display_val=g(c_idn), role_hint="caf_id")
                            if nm:
                                _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="caf_records", source_row_no=src_row_no, source_page_no=None, entity_type="NAME", norm_val=nm.lower().strip(), display_val=nm, role_hint="caf_subscriber")
                            rows_accepted += 1

                    elif rec_type == "BANK_STATEMENT":
                        joined_meta = (fname + " " + " ".join(headers)).lower()
                        profile_name = "GENERIC"
                        col_map = {
                            "date": ["txn datetime", "date time", "txn date", "date"],
                            "narration": ["narration", "particulars", "description", "remarks"],
                            "debit": ["debit", "withdrawal"],
                            "credit": ["credit", "deposit"],
                            "balance": ["balance"],
                            "mode": ["mode", "channel"],
                            "cp": ["counterparty", "party", "beneficiary"],
                            "ref": ["upi", "ref", "utr"],
                            "account": ["account", "acct"],
                        }
                        for prof in bank_profiles:
                            if any(kw in joined_meta for kw in prof.get("detect_keywords", [])):
                                profile_name = prof["name"]
                                for k, v in prof.get("columns", {}).items():
                                    if k in col_map:
                                        col_map[k] = v
                                break
                        c_acct = _find_col(headers, col_map["account"])
                        c_dt = _find_col(headers, col_map["date"])
                        c_narr = _find_col(headers, col_map["narration"])
                        c_dr = _find_col(headers, col_map["debit"])
                        c_cr = _find_col(headers, col_map["credit"])
                        c_bal = _find_col(headers, col_map["balance"])
                        c_mode = _find_col(headers, col_map["mode"])
                        c_cp = _find_col(headers, col_map["cp"])
                        c_ref = _find_col(headers, col_map["ref"])

                        prev_bal: Decimal | None = None
                        for offset, row in enumerate(data_rows, start=1):
                            if not any(str(x).strip() for x in row):
                                continue
                            src_row_no = h_1idx + offset
                            rows_read += 1
                            g = lambda i: row[i].strip() if i is not None and i < len(row) else None
                            raw_ts = g(c_dt)
                            utc_ts = parse_timestamp_to_utc(raw_ts, src_tz)
                            dr, cr, bal = _parse_decimal(g(c_dr)), _parse_decimal(g(c_cr)), _parse_decimal(g(c_bal))
                            narr = g(c_narr) or ""
                            if not utc_ts:
                                rows_rejected += 1
                                cur.execute("INSERT INTO import_rejections (case_id, case_file_id, source_row_no, raw_content, rejection_reason) VALUES (%s,%s,%s,%s,%s)", (case_id, fid, src_row_no, ",".join(row), "Unparseable transaction date/time"))
                                continue
                            if prev_bal is not None and bal is not None:
                                exp = prev_bal - (dr or Decimal("0")) + (cr or Decimal("0"))
                                if abs(exp - bal) > Decimal("0.05"):
                                    warnings.append(f"Row {src_row_no}: balance continuity delta (expected {exp}, got {bal})")
                            if bal is not None:
                                prev_bal = bal
                            upi_ref = g(c_ref)
                            if not upi_ref and narr:
                                m = _UPI_REF_RE.search(narr)
                                upi_ref = m.group(1) if m else None
                            raw_acct = g(c_acct)
                            acct_norm = re.sub(r"\s+", "", raw_acct).upper() if raw_acct else None
                            cur.execute(
                                """
                                INSERT INTO bank_transactions
                                  (case_id, case_file_id, source_row_no, bank_profile, account_number, account_norm,
                                   txn_date, raw_txn_ts, txn_ts, narration, debit, credit, balance, mode,
                                   counterparty, upi_ref_number, raw_row_json)
                                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                                """,
                                (case_id, fid, src_row_no, profile_name, raw_acct, acct_norm, utc_ts.date(), raw_ts, utc_ts,
                                 narr, dr, cr, bal, g(c_mode), g(c_cp), upi_ref,
                                 json.dumps({headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))})),
                            )
                            _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="bank_transactions", source_row_no=src_row_no, source_page_no=None, entity_type="BANK_ACCOUNT", norm_val=acct_norm, display_val=raw_acct, role_hint="bank_account")
                            for um in _EMAIL_OR_UPI_RE.findall(narr):
                                _index_entity(cur, owner_user_id=user["id"], case_id=case_id, case_file_id=fid, source_table="bank_transactions", source_row_no=src_row_no, source_page_no=None, entity_type="UPI_ID", norm_val=um.lower(), display_val=um, role_hint="narration_upi")
                            rows_accepted += 1

                    else:  # OTHER tabular
                        text_blob = "\n".join(",".join(r) for r in data_rows[:200])
                        if text_blob.strip():
                            cur.execute("INSERT INTO document_chunks (case_id, case_file_id, source_row_no, chunk_index, content_text, is_ocr, ocr_review_ok) VALUES (%s,%s,1,1,%s,FALSE,TRUE)", (case_id, fid, text_blob))
                            rows_read = rows_accepted = 1

                elif fmt == "TEXT":
                    txt = fpath.read_text(encoding="utf-8-sig", errors="replace").strip()
                    if txt:
                        cur.execute("INSERT INTO document_chunks (case_id, case_file_id, source_row_no, chunk_index, content_text, is_ocr, ocr_review_ok) VALUES (%s,%s,1,1,%s,FALSE,TRUE)", (case_id, fid, txt))
                        rows_read = rows_accepted = 1

                final_status = "PARSED" if rows_rejected == 0 else "PARTIAL_ERROR"
                cur.execute(
                    """
                    UPDATE case_files
                       SET status = %s::file_status, hash_verified_at_parse = TRUE,
                           last_verified_sha256 = %s, last_verified_at = now(),
                           source_timezone = %s, tz_assumed_flag = %s,
                           rows_read = %s, rows_accepted = %s, rows_rejected = %s,
                           warnings_json = %s::jsonb, parsed_at = now(), updated_at = now()
                     WHERE id = %s
                    """,
                    (final_status, current_sha, src_tz, tz_assumed, rows_read, rows_accepted, rows_rejected, json.dumps(warnings), fid),
                )
                cur.execute(
                    """
                    UPDATE job_items
                       SET status = %s::job_status, checkpoint_offset = %s,
                           rows_read = %s, rows_accepted = %s, rows_rejected = %s,
                           warnings_json = %s::jsonb, finished_at = now(), updated_at = now()
                     WHERE job_id = %s AND case_file_id = %s
                    """,
                    ("COMPLETED" if rows_rejected == 0 else "COMPLETED_WITH_WARNINGS", rows_read, rows_read, rows_accepted, rows_rejected, json.dumps(warnings), job_id, fid),
                )
                completed += 1
                write_audit_event(event_type="PARSE_COMPLETE", user=user, case_id=case_id, source_file_ref=f"{fname} sha256:{current_sha}", details={"read": rows_read, "accepted": rows_accepted, "rejected": rows_rejected}, conn=conn)
                summaries.append({
                    "file_id": fid, "file_name": fname, "record_type": rec_type, "status": final_status,
                    "hash_verified_at_parse": True, "source_timezone": src_tz,
                    "rows_read": rows_read, "rows_accepted": rows_accepted, "rows_rejected": rows_rejected, "warnings": warnings,
                })

            job_final = "COMPLETED" if failed == 0 else ("COMPLETED_WITH_WARNINGS" if completed > 0 else "FAILED")
            cur.execute("UPDATE import_jobs SET status = %s::job_status, completed_items = %s, failed_items = %s, finished_at = now(), updated_at = now() WHERE id = %s", (job_final, completed, failed, job_id))
            cur.execute("UPDATE cases SET last_activity_at = now(), updated_at = now() WHERE id = %s", (case_id,))
    return {"job_id": job_id, "status": job_final, "summaries": summaries}
