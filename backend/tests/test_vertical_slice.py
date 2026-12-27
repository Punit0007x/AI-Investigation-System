"""End-to-end verification test for Phase 1 Thin Vertical Slice."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.main import app  # noqa: E402
from app.db import get_conn  # noqa: E402


def main() -> None:
    sample_dir = str((ROOT / "sample_evidence" / "CR-102-2026").resolve())

    with TestClient(app) as client:
        # 1. Health
        h = client.get("/api/v1/health")
        assert h.status_code == 200 and h.json()["offline_mode"] is True

        # 2. IO & Admin login
        io_tok = client.post("/api/v1/auth/login", json={"username": "io_officer", "password": "Officer@2026!"}).json()["access_token"]
        adm_tok = client.post("/api/v1/auth/login", json={"username": "admin_user", "password": "Admin@2026!"}).json()["access_token"]
        io_h = {"Authorization": f"Bearer {io_tok}"}
        adm_h = {"Authorization": f"Bearer {adm_tok}"}

        # 3. FR-1.3 RBAC: Admin MUST get 403 on investigation endpoints
        assert client.get("/api/v1/cases", headers=adm_h).status_code == 403
        # IO MUST get 403 on admin endpoints
        assert client.get("/api/v1/admin/audit-log", headers=io_h).status_code == 403

        # 4. FR-1.4 App-only lock returns 423
        assert client.post("/api/v1/auth/lock", headers=io_h).status_code == 200
        assert client.get("/api/v1/cases", headers=io_h).status_code == 423
        assert client.post("/api/v1/auth/unlock", headers=io_h, json={"password": "Officer@2026!"}).status_code == 200

        # 5. Create case (or reuse if re-running test) + bind folder
        cases = client.get("/api/v1/cases", headers=io_h).json()
        existing = [c for c in cases if c["crime_number"] == "TEST-VS-001"]
        if existing:
            case_id = existing[0]["id"]
        else:
            c_res = client.post("/api/v1/cases", headers=io_h, json={
                "crime_number": "TEST-VS-001",
                "incident_date": "2026-12-10",
                "station": "Cyber Crime PS",
                "district": "Chennai",
                "description": "Vertical slice E2E test",
            })
            assert c_res.status_code == 201, c_res.text
            case_id = c_res.json()["id"]
            b_res = client.post(f"/api/v1/cases/{case_id}/folder", headers=io_h, json={
                "evidence_folder_path": sample_dir,
                "evidence_drive_label": "Synthetic Test Drive",
            })
            assert b_res.status_code == 200, b_res.text

        # 6. Scan folder + SHA-256 + classify
        scan_res = client.post(f"/api/v1/cases/{case_id}/scan", headers=io_h)
        assert scan_res.status_code == 200, scan_res.text
        files = scan_res.json()["files"]
        assert len(files) >= 2
        fids = [f["id"] for f in files]

        # 7. Parse confirmed files (verifies TOCTOU re-hash + rejection row captured!)
        p_res = client.post(f"/api/v1/cases/{case_id}/parse", headers=io_h, json={"file_ids": fids, "confirmed": True})
        assert p_res.status_code == 200, p_res.text
        summaries = {s["file_name"]: s for s in p_res.json()["summaries"]}
        assert summaries["airtel_cdr_sample.csv"]["hash_verified_at_parse"] is True
        assert summaries["airtel_cdr_sample.csv"]["rows_accepted"] == 13
        assert summaries["airtel_cdr_sample.csv"]["rows_rejected"] == 1
        assert summaries["sbi_bank_sample.csv"]["rows_accepted"] == 7

        # 8. Deterministic analytics tools (canonical E.164 normalization!)
        prof = client.get(f"/api/v1/cases/{case_id}/analytics/number-profile?phone=9876543210", headers=io_h).json()
        assert prof["executed_params"]["phone_norm"] == "919876543210"
        assert len(prof["tool_cards"]) >= 2

        corr = client.get(f"/api/v1/cases/{case_id}/analytics/correlations?window_minutes=60", headers=io_h).json()
        assert len(corr["call_bank"]["tool_cards"][0]["rows"]) >= 3

        # 9. Chat: unprompted legal blocked, explicit legal carries advisory, Tamil mirrored
        sess_id = client.post(f"/api/v1/cases/{case_id}/chat/sessions", headers=io_h).json()["id"]
        reply_en = client.post(
            f"/api/v1/cases/{case_id}/chat/sessions/{sess_id}/messages",
            headers=io_h,
            json={"message": "Profile 9876543210"},
        ).json()
        assert reply_en["legal_advisory_applied"] is False
        assert reply_en["tool_cards"] and reply_en["citations"]

        reply_ta = client.post(
            f"/api/v1/cases/{case_id}/chat/sessions/{sess_id}/messages",
            headers=io_h,
            json={"message": "9876543210 அழைப்பு விவரங்கள்"},
        ).json()
        assert reply_ta["detected_language"] == "ta"

        reply_mixed = client.post(
            f"/api/v1/cases/{case_id}/chat/sessions/{sess_id}/messages",
            headers=io_h,
            json={"message": "Profile 9876543210 காட்டு"},
        ).json()
        assert reply_mixed["detected_language"] == "mixed"

        reply_legal = client.post(
            f"/api/v1/cases/{case_id}/chat/sessions/{sess_id}/messages",
            headers=io_h,
            json={"message": "What legal sections apply?"},
        ).json()
        assert reply_legal["legal_advisory_applied"] is True
        assert "Legal Cell" in reply_legal["content"]

        # 10. Official Notice (FR-4.3: NO hashes, NO disclaimer)
        n_res = client.post(f"/api/v1/cases/{case_id}/documents/notice", headers=io_h, json={
            "recipient_org": "Bharti Airtel Ltd",
            "subject": "Request for Certified CDR",
            "target_identifier": "+919123456780",
            "date_range": "2026-12-01 to 2026-12-15",
        })
        assert n_res.status_code == 201, n_res.text
        assert n_res.json()["includes_source_hashes"] is False
        assert n_res.json()["includes_disclaimer"] is False

        # 11. BSA §63(4) Draft Certificate (hashes included, DRAFT banner)
        b_res = client.post(f"/api/v1/cases/{case_id}/documents/bsa63-draft", headers=io_h, json={
            "file_ids": fids,
            "part_a_custodian_name": "Inspector K. Aravind",
            "part_a_designation": "IO",
        })
        assert b_res.status_code == 201, b_res.text
        assert b_res.json()["document"]["includes_source_hashes"] is True
        assert b_res.json()["certificate"]["status"] == "DRAFT"

        # 12. Audit hash chain valid & immutable trigger works
        ver = client.get("/api/v1/admin/audit-log/verify", headers=adm_h).json()
        assert ver["is_valid"] is True and ver["entries_checked"] >= 8

        # 13. Zero-PII check on operational app.log
        log_path = ROOT / "data" / "logs" / "app.log"
        if log_path.exists():
            log_txt = log_path.read_text(encoding="utf-8")
            assert "9876543210" not in log_txt
            assert "RAMESH" not in log_txt

        # Verify DB trigger blocks DELETE on audit_log
        blocked = False
        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM audit_log")
        except Exception as exc:
            blocked = "append-only" in str(exc)
        assert blocked, "audit_log DELETE trigger did not fire!"

    print("ALL PHASE 1 VERTICAL-SLICE E2E CHECKS PASSED!")


if __name__ == "__main__":
    main()
