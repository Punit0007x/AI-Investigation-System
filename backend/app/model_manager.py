"""Offline .modelpack release installer, SHA-256 verifier & activate/rollback manager (FR-15.8-15.9)."""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

from .config import DATA_ROOT
from .db import get_conn
from .security import write_audit_event

MODELS_DIR = DATA_ROOT / "models"


def _sha256_bytes(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def list_models() -> list[dict[str, Any]]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM model_releases ORDER BY installed_at DESC")
            return cur.fetchall()


def install_modelpack(package_path: str, admin_user: dict[str, Any]) -> dict[str, Any]:
    """Verify manifest.json + SHA-256 file hashes from offline tar/dir .modelpack before registering."""
    src = Path(package_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError("Model package path not found.")

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    staging = MODELS_DIR / f"_staging_{src.stem}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    try:
        if src.is_dir():
            shutil.copytree(src, staging, dirs_exist_ok=True)
        else:
            with tarfile.open(src, "r:*") as tf:
                # Safe extraction check against path traversal
                for member in tf.getmembers():
                    if member.name.startswith("/") or ".." in Path(member.name).parts:
                        raise ValueError(f"Unsafe path in archive: {member.name}")
                tf.extractall(staging)

        manifest_file = staging / "manifest.json"
        if not manifest_file.exists():
            raise ValueError("Missing manifest.json inside .modelpack.")
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))

        name = manifest["name"]
        version = manifest["version"]
        base_model = manifest["base_model"]["name"] if isinstance(manifest["base_model"], dict) else str(manifest["base_model"])
        license_str = manifest["base_model"].get("license", "UNKNOWN") if isinstance(manifest["base_model"], dict) else manifest.get("license", "UNKNOWN")
        expected_files: dict[str, str] = manifest.get("files", {})

        verified_hashes: dict[str, str] = {}
        for rel, exp_sha in expected_files.items():
            fp = (staging / rel).resolve()
            if staging not in fp.parents or not fp.exists():
                raise ValueError(f"Referenced model file missing: {rel}")
            actual = _sha256_bytes(fp)
            if actual != exp_sha:
                raise ValueError(f"SHA-256 mismatch for {rel}: expected {exp_sha[:12]}..., got {actual[:12]}...")
            verified_hashes[rel] = actual

        bundle_digest = hashlib.sha256(
            json.dumps(verified_hashes, sort_keys=True).encode("utf-8")
        ).hexdigest()

        final_rel = f"{name}_{version}".replace("/", "_")
        final_dir = MODELS_DIR / final_rel
        if final_dir.exists():
            shutil.rmtree(final_dir)
        staging.rename(final_dir)

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO model_releases
                      (name, version, base_model, license, quantization, sha256_bundle,
                       file_hashes_json, manifest_json, storage_rel_path, is_active,
                       installed_by, last_verified_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, FALSE, %s, now())
                    RETURNING *
                    """,
                    (
                        name, version, base_model, license_str,
                        manifest.get("base_model", {}).get("quantization") if isinstance(manifest.get("base_model"), dict) else None,
                        bundle_digest, json.dumps(verified_hashes), json.dumps(manifest),
                        final_rel, admin_user["id"],
                    ),
                )
                row = cur.fetchone()
                write_audit_event(
                    event_type="MODEL_INSTALL",
                    user=admin_user,
                    model_version=f"{name}:{version}",
                    source_file_ref=f"{name}:{version} sha256:{bundle_digest}",
                    conn=conn,
                )
        return row
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def activate_model(model_id: str, admin_user: dict[str, Any]) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM model_releases WHERE id = %s", (model_id,))
            target = cur.fetchone()
            if not target:
                raise ValueError("Model release not found.")
            cur.execute("SELECT id, name, version FROM model_releases WHERE is_active = TRUE LIMIT 1")
            prev = cur.fetchone()
            cur.execute("UPDATE model_releases SET is_active = FALSE WHERE is_active = TRUE")
            cur.execute("UPDATE model_releases SET is_active = TRUE, last_verified_at = now() WHERE id = %s RETURNING *", (model_id,))
            row = cur.fetchone()
            ev = "MODEL_ROLLBACK" if prev else "MODEL_ACTIVATE"
            write_audit_event(
                event_type=ev,
                user=admin_user,
                model_version=f"{row['name']}:{row['version']}",
                details={"previous_model": f"{prev['name']}:{prev['version']}" if prev else None},
                conn=conn,
            )
    return row
