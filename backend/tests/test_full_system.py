"""Comprehensive E2E test covering Phases 1–5 (all parsers, OCR eng+tam, CGNAT, cross-case, workflows, docgen, BSA §63, Ed25519 audit, anonymiser, modelpack)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.main import app  # noqa: E402
from app.db import get_conn  # noqa: E402


def _prepare_synthetic_assets() -> tuple[Path, Path, Path]:
    ev1 = ROOT / "sample_evidence" / "CR-102-2026"
    ev2 = ROOT / "sample_evidence" / "CR-205-2026"
    ev2.mkdir(parents=True, exist_ok=True)

    # IPDR CSV with shared CGNAT public IP + ports
    (ev1 / "ipdr_sample.csv").write_text(
        "Subscriber,Source IP,Source Port,Dest IP,Dest Port,Session Start,Session End,Data Volume,Public IP,NAT Details\n"
        "9876543210,10.24.1.15,54321,142.250.193.78,443,2026-12-10 09:15:00,2026-12-10 09:25:00,154000,49.37.110.22,CGNAT-TN-1\n"
        "9876543210,10.24.1.15,55100,172.217.163.46,443,2026-12-11 02:20:00,2026-12-11 02:28:00,92000,49.37.110.22,CGNAT-TN-1\n",
        encoding="utf-8",
    )

    # CAF CSV
    (ev1 / "caf_sample.csv").write_text(
        "Mobile,Subscriber Name,Father/Spouse Name,DOB,Address,ID Type,ID Number,SIM ICCID,IMEI,Activation Date,Operator,Circle\n"
        "9876543210,K. Senthil Kumar,Kannan,1992-04-12,14 Gandhi Road T Nagar Chennai,Aadhaar,XXXX-XXXX-4412,8991450000123456789,356789012345671,2024-01-15,Airtel,Tamil Nadu\n",
        encoding="utf-8",
    )

    # Scanned image for local Tesseract OCR (eng+tam)
    img = Image.new("RGB", (900, 220), "white")
    draw = ImageDraw.Draw(img)
    draw.text((30, 40), "CAF EXTRACT - SUBSCRIBER: K. SENTHIL KUMAR", fill="black")
    draw.text((30, 95), "MOBILE: 9876543210  OPERATOR: AIRTEL CHENNAI", fill="black")
    img.save(ev1 / "scanned_caf_notice.png")

    # Second case folder sharing phone 9876543210 and public IP 49.37.110.22 (different port -> MEDIUM/WEAK CGNAT)
    (ev2 / "case2_ipdr.csv").write_text(
        "Subscriber,Source IP,Source Port,Dest IP,Dest Port,Session Start,Session End,Data Volume,Public IP,NAT Details\n"
        "9876543210,10.24.9.88,54321,142.250.193.78,443,2026-12-10 09:18:00,2026-12-10 09:22:00,45000,49.37.110.22,CGNAT-TN-1\n"
        "9000011111,10.24.9.99,61000,142.250.193.78,443,2026-12-18 12:00:00,2026-12-18 12:05:00,12000,49.37.110.22,CGNAT-TN-2\n",
        encoding="utf-8",
    )

    # Offline .modelpack directory
    mp = ROOT / "sample_evidence" / "sample_modelpack"
    (mp / "weights").mkdir(parents=True, exist_ok=True)
    dummy_w = mp / "weights" / "model.gguf"
    dummy_w.write_bytes(b"GGUF-SYNTHETIC-TEST-BUNDLE")
    w_sha = hashlib.sha256(dummy_w.read_bytes()).hexdigest()
    (mp / "manifest.json").write_text(
        json.dumps({
            "schema_version": "1.1",
            "name": "synthetic-test-modelpack",
            "version": "0.0.1",
            "synthetic_fixture": True,
            "note": "Non-inference fixture used ONLY to test offline SHA-256 manifest verification.",
            "base_model": {"name": "synthetic-test-weights", "license": "TEST-ONLY", "quantization": "NONE"},
            "files": {"weights/model.gguf": w_sha},
        }),
        encoding="utf-8",
    )
    return ev1, ev2, mp


def main() -> None:
    ev1, ev2, mp = _prepare_synthetic_assets()

    with TestClient(app) as client:
        io_tok = client.post("/api/v1/auth/login", json={"username": "io_officer", "password": "Officer@2026!"}).json()["access_token"]
        adm_tok = client.post("/api/v1/auth/login", json={"username": "admin_user", "password": "Admin@2026!"}).json()["access_token"]
        io_h = {"Authorization": f"Bearer {io_tok}"}
        adm_h = {"Authorization": f"Bearer {adm_tok}"}

        # Ensure Case 1 & Case 2 exist
        cases = {c["crime_number"]: c for c in client.get("/api/v1/cases", headers=io_h).json()}
        if "TEST-VS-001" not in cases:
            c1 = client.post("/api/v1/cases", headers=io_h, json={"crime_number": "TEST-VS-001", "incident_date": "2026-12-10", "station": "Cyber Crime PS", "district": "Chennai", "description": "Case 1"}).json()
            client.post(f"/api/v1/cases/{c1['id']}/folder", headers=io_h, json={"evidence_folder_path": str(ev1)})
        else:
            c1 = cases["TEST-VS-001"]

        if "TEST-CROSS-002" not in cases:
            c2 = client.post("/api/v1/cases", headers=io_h, json={"crime_number": "TEST-CROSS-002", "incident_date": "2026-12-10", "station": "Cyber Crime PS", "district": "Chennai", "description": "Case 2"}).json()
            client.post(f"/api/v1/cases/{c2['id']}/folder", headers=io_h, json={"evidence_folder_path": str(ev2)})
        else:
            c2 = cases["TEST-CROSS-002"]

        # Scan & parse both cases (CDR + Bank + IPDR + CAF + scanned PNG)
        f1 = client.post(f"/api/v1/cases/{c1['id']}/scan", headers=io_h).json()["files"]
        f2 = client.post(f"/api/v1/cases/{c2['id']}/scan", headers=io_h).json()["files"]
        p1 = client.post(f"/api/v1/cases/{c1['id']}/parse", headers=io_h, json={"file_ids": [x["id"] for x in f1], "confirmed": True}).json()
        p2 = client.post(f"/api/v1/cases/{c2['id']}/parse", headers=io_h, json={"file_ids": [x["id"] for x in f2], "confirmed": True}).json()
        assert p1["status"] in {"COMPLETED", "COMPLETED_WITH_WARNINGS"}
        assert p2["status"] == "COMPLETED"

        # Local Tesseract OCR (eng+tam) on scanned_caf_notice.png
        ocr_targets = [x["id"] for x in f1 if x["file_name"] == "scanned_caf_notice.png"]
        ocr_res = client.post(f"/api/v1/cases/{c1['id']}/ocr/run", headers=io_h, json={"file_ids": ocr_targets, "languages": "eng+tam", "min_confidence": 80})
        assert ocr_res.status_code == 200, ocr_res.text
        pages = client.get(f"/api/v1/cases/{c1['id']}/ocr/files/{ocr_targets[0]}/pages", headers=io_h).json()
        assert len(pages) == 1 and pages[0]["output_label"] == "processed extract (OCR)"

        # Cross-case entity links (FR-2.4)
        cc = client.get(f"/api/v1/cases/{c1['id']}/cross-case-links", headers=io_h).json()
        assert any(l["linked_crime_number"] == "TEST-CROSS-002" for l in cc["links"])

        # CGNAT-tiered IP correlation (STRONG vs WEAK_CGNAT_AMBIGUOUS)
        corr = client.get(f"/api/v1/cases/{c1['id']}/analytics/correlations", headers=io_h).json()
        tiers = {row[2] for row in corr["ip_cgnat"]["tool_cards"][0]["rows"]}
        assert "STRONG" in tiers and "WEAK_CGNAT_AMBIGUOUS" in tiers

        # Telecom & Financial patterns (FR-8.4, FR-8.5)
        pats = client.get(f"/api/v1/cases/{c1['id']}/analytics/patterns", headers=io_h).json()
        assert pats["telecom"]["tool_cards"] and pats["financial"]["tool_cards"]

        # Investigation gaps & bounded workflow
        gaps = client.get(f"/api/v1/cases/{c1['id']}/analytics/gaps", headers=io_h).json()
        assert gaps["tool_cards"]
        wf = client.post(f"/api/v1/cases/{c1['id']}/workflows/run", headers=io_h, json={"workflow_name": "profile_suspect", "params": {"phone": "9876543210"}}).json()
        assert wf["status"] == "AWAITING_IO_APPROVAL"

        # Report (PDF+DOCX with hashes & disclaimer) + Email Draft (TXT, no hashes)
        rep = client.post(f"/api/v1/cases/{c1['id']}/documents/report", headers=io_h, json={"title": "Full E2E Report"}).json()
        assert len(rep["documents"]) == 2
        assert all(d["includes_source_hashes"] and d["includes_disclaimer"] for d in rep["documents"])

        eml = client.post(f"/api/v1/cases/{c1['id']}/documents/email-draft", headers=io_h, json={"recipient_email": "nodal@airtel.example", "subject": "Preservation", "body": "Preserve CDR."}).json()
        assert eml["format"] == "TXT" and eml["includes_source_hashes"] is False

        # Admin: Ed25519 Audit Chain Head Signing + Verification
        ckpt = client.post("/api/v1/admin/audit-log/checkpoints/sign", headers=adm_h)
        assert ckpt.status_code == 201, ckpt.text
        ver = client.get("/api/v1/admin/audit-log/verify", headers=adm_h).json()
        assert ver["is_valid"] is True and ver["checkpoints_checked"] >= 1

        # Admin: Anonymiser Preview (logs ANON_PREVIEW_RAW_VIEW) + Export
        prev = client.post("/api/v1/admin/anonymise/preview", headers=adm_h, json={"case_id": c1["id"]}).json()
        assert prev["pii_check_passed"] is True
        exp = client.post("/api/v1/admin/anonymise/export", headers=adm_h, json={"preview_id": prev["preview_id"], "admin_confirmed_no_pii": True}).json()
        assert exp["sha256"]

        # Admin: Offline .modelpack install & activate
        models = client.get("/api/v1/admin/models", headers=adm_h).json()
        if not any(m["name"] == "synthetic-test-modelpack" for m in models):
            ins = client.post("/api/v1/admin/models/install", headers=adm_h, json={"package_path": str(mp)})
            assert ins.status_code == 201, ins.text
            mid = ins.json()["id"]
        else:
            mid = [m["id"] for m in models if m["name"] == "synthetic-test-modelpack"][0]
        act = client.post(f"/api/v1/admin/models/{mid}/activate", headers=adm_h)
        assert act.status_code == 200 and act.json()["is_active"] is True

    print("ALL FULL-SYSTEM (PHASES 1-5) E2E CHECKS PASSED!")


if __name__ == "__main__":
    main()
