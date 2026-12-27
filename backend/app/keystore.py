"""Encrypted at-rest Ed25519 audit signing keystore (FR-13.2, Sec 16).

The private signing key is NEVER stored in plaintext. It is sealed with
AES-256-GCM using a key derived via scrypt from a passphrase held in the OS
secret store (macOS Keychain / Linux Secret Service / Windows DPAPI) or, for
headless deployments, supplied through AI_INV_KEYSTORE_PASS.

A separate public key file allows checkpoint verification without unlocking
the private key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .config import DATA_ROOT

KEY_DIR = DATA_ROOT / "keystore"
ENC_KEY_PATH = KEY_DIR / "audit_ed25519.pem.enc"
PUB_KEY_PATH = KEY_DIR / "audit_ed25519_pub.pem"
LEGACY_KEY_PATH = KEY_DIR / "audit_ed25519.pem"
WINDOWS_DPAPI_PATH = KEY_DIR / "audit_key.dpapi"

KEYCHAIN_SERVICE = "ai-investigation-keystore"
KEYCHAIN_ACCOUNT = "audit-signing-key"
_PASS_ENV = "AI_INV_KEYSTORE_PASS"


def _run(cmd: list[str], *, timeout: int = 5) -> str | None:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def _macos_read() -> str | None:
    return _run([
        "security", "find-generic-password",
        "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w",
    ])


def _macos_write(passphrase: str) -> bool:
    return _run([
        "security", "add-generic-password", "-U",
        "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w", passphrase,
    ]) is not None


def _linux_read() -> str | None:
    return _run([
        "secret-tool", "lookup", "service", KEYCHAIN_SERVICE, "account", KEYCHAIN_ACCOUNT,
    ])


def _linux_write(passphrase: str) -> bool:
    proc = subprocess.run(
        ["secret-tool", "store", "service", KEYCHAIN_SERVICE, "account", KEYCHAIN_ACCOUNT],
        input=passphrase, text=True, capture_output=True, timeout=5, check=False,
    )
    return proc.returncode == 0


def _windows_dpapi_command(protect: bool, payload: str = "") -> list[str]:
    if protect:
        script = (
            "Add-Type -AssemblyName System.Security; "
            f"$p = '{payload}'; "
            "$b = [Text.Encoding]::UTF8.GetBytes($p); "
            "$e = [Security.Cryptography.ProtectedData]::Protect("
            "$b, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser); "
            "[Convert]::ToBase64String($e)"
        )
    else:
        script = (
            "Add-Type -AssemblyName System.Security; "
            f"$b = [Convert]::FromBase64String((Get-Content -Raw '{payload}')); "
            "[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect("
            "$b, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser))"
        )
    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]


def _windows_read() -> str | None:
    if not WINDOWS_DPAPI_PATH.exists():
        return None
    return _run(_windows_dpapi_command(False, str(WINDOWS_DPAPI_PATH)))


def _windows_write(passphrase: str) -> bool:
    enc = _run(_windows_dpapi_command(True, passphrase))
    if not enc:
        return False
    _atomic_write(WINDOWS_DPAPI_PATH, enc.encode("ascii"))
    return True


def _resolve_passphrase(*, create: bool = False) -> str | None:
    env_pass = os.getenv(_PASS_ENV)
    if env_pass:
        return env_pass
    if sys.platform == "darwin":
        stored = _macos_read()
        if stored:
            return stored
        if create and _macos_write(secrets.token_urlsafe(48)):
            return _macos_read()
    elif sys.platform.startswith("linux"):
        stored = _linux_read()
        if stored:
            return stored
        if create and _linux_write(secrets.token_urlsafe(48)):
            return _linux_read()
    elif os.name == "nt":
        stored = _windows_read()
        if stored:
            return stored
        if create and _windows_write(secrets.token_urlsafe(48)):
            return _windows_read()
    return None


def _derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def _encrypt_pem(pem: bytes, passphrase: str) -> bytes:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_derive_key(passphrase, salt)).encrypt(nonce, pem, None)
    envelope = {
        "version": 1,
        "kdf": "scrypt",
        "kdf_params": {"n": 2**15, "r": 8, "p": 1, "dklen": 32},
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }
    return json.dumps(envelope, separators=(",", ":")).encode("utf-8")


def _decrypt_pem(blob: bytes, passphrase: str) -> bytes:
    env = json.loads(blob.decode("utf-8"))
    return AESGCM(_derive_key(passphrase, base64.b64decode(env["salt"]))).decrypt(
        base64.b64decode(env["nonce"]), base64.b64decode(env["ciphertext"]), None
    )


def _atomic_write(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def _secure_delete(path: Path) -> None:
    try:
        length = path.stat().st_size
        with open(path, "r+b") as fh:
            fh.write(b"\x00" * length)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


def _public_pem(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _key_id_from_private(priv: Ed25519PrivateKey) -> str:
    raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def load_public_key() -> Ed25519PublicKey | None:
    """Load the public verification key without unlocking the private key."""
    if PUB_KEY_PATH.exists():
        pub = serialization.load_pem_public_key(PUB_KEY_PATH.read_bytes())
        if isinstance(pub, Ed25519PublicKey):
            return pub
    if LEGACY_KEY_PATH.exists():
        priv = serialization.load_pem_private_key(LEGACY_KEY_PATH.read_bytes(), password=None)
        if isinstance(priv, Ed25519PrivateKey):
            return priv.public_key()
    return None


def load_or_create_signing_key() -> tuple[Ed25519PrivateKey, str]:
    """Load or first-run-create the encrypted Ed25519 signing key.

    Migrates an existing plaintext `audit_ed25519.pem` to the encrypted format
    and securely deletes the plaintext file so old checkpoints remain valid.
    """
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    passphrase = _resolve_passphrase(create=True)
    if not passphrase:
        raise RuntimeError(
            "No keystore passphrase available. Set AI_INV_KEYSTORE_PASS or configure an OS "
            "secret store (Keychain / Secret Service / Windows DPAPI) before signing audit checkpoints."
        )

    if ENC_KEY_PATH.exists():
        pem = _decrypt_pem(ENC_KEY_PATH.read_bytes(), passphrase)
        priv = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise RuntimeError("Invalid Ed25519 key type in encrypted keystore.")
    elif LEGACY_KEY_PATH.exists():
        priv = serialization.load_pem_private_key(LEGACY_KEY_PATH.read_bytes(), password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise RuntimeError("Invalid Ed25519 key type in legacy keystore.")
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        _atomic_write(ENC_KEY_PATH, _encrypt_pem(pem, passphrase))
        _secure_delete(LEGACY_KEY_PATH)
    else:
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        _atomic_write(ENC_KEY_PATH, _encrypt_pem(pem, passphrase))

    if not PUB_KEY_PATH.exists():
        _atomic_write(PUB_KEY_PATH, _public_pem(priv), mode=0o644)
    return priv, _key_id_from_private(priv)


def migrate_plaintext_key() -> bool:
    """Return True if a legacy plaintext key was migrated during this call."""
    if not LEGACY_KEY_PATH.exists():
        return False
    load_or_create_signing_key()
    return not LEGACY_KEY_PATH.exists()


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "migrate":
        migrated = migrate_plaintext_key()
        print("KEYSTORE_MIGRATED" if migrated else "KEYSTORE_ALREADY_ENCRYPTED")
    elif cmd == "status":
        pub = load_public_key()
        print(f"ENCRYPTED_KEY_PRESENT={ENC_KEY_PATH.exists()}")
        print(f"PLAINTEXT_KEY_PRESENT={LEGACY_KEY_PATH.exists()}")
        print(f"PUBLIC_KEY_PRESENT={PUB_KEY_PATH.exists()}")
        if pub:
            raw = pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
            print(f"KEY_ID={hashlib.sha256(raw).hexdigest()[:16]}")
    else:
        raise SystemExit(f"Unknown keystore command: {cmd}")


if __name__ == "__main__":
    main()
