"""Genera las claves locales en keys/ si no existen:
- Clave maestra AES-256 (32 bytes): keys/aes_master.key
- Par de claves RSA-3072: keys/rsa_private.pem y keys/rsa_public.pem

Aplica permisos restrictivos (0600 para claves privadas/simétricas, 0644 para la pública).
Idempotente: nunca sobrescribe claves existentes.
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from app.config import Config  # noqa: E402


def _write_restricted(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.write_bytes(data)
    try:
        os.chmod(path, mode)
    except OSError:
        # En sistemas que no soporten chmod POSIX (p. ej. Windows), se omite sin fallar.
        pass


def main() -> None:
    keys_dir = Path(Config.KEYS_DIR)
    keys_dir.mkdir(parents=True, exist_ok=True)

    aes_path = keys_dir / "aes_master.key"
    if aes_path.exists():
        print(f"[SKIP] Clave AES-256 ya existe: {aes_path}")
    else:
        _write_restricted(aes_path, secrets.token_bytes(32), mode=0o600)
        print(f"[OK] Clave AES-256 generada en: {aes_path}")

    priv_path = keys_dir / "rsa_private.pem"
    pub_path = keys_dir / "rsa_public.pem"
    if priv_path.exists() and pub_path.exists():
        print(f"[SKIP] Par RSA-3072 ya existe: {priv_path}, {pub_path}")
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        priv_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        _write_restricted(priv_path, priv_bytes, mode=0o600)
        _write_restricted(pub_path, pub_bytes, mode=0o644)
        print(f"[OK] Par RSA-3072 generado en: {priv_path} y {pub_path}")


if __name__ == "__main__":
    main()
