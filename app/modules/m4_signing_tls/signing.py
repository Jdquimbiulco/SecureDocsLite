"""Firma y verificación digital RSA del Módulo 4 (Firma RSA y TLS - JaGuaquin).

Firmas FIJAS (NO cambiar firma ni tipo de retorno):
- sign_hash(hash_hex: str) -> bytes
- verify_signature(hash_hex: str, signature: bytes) -> bool

Implementación:
- RSA-3072 con esquema **RSA-PSS** y **SHA-256** (MGF1-SHA256).
- Clave privada: ``<KEYS_DIR>/rsa_private.pem``.
- Clave pública: ``<KEYS_DIR>/rsa_public.pem`` (si falta, se deriva de la privada).
- El módulo firma el ``sha256`` YA guardado en la tabla ``documents`` (vía
  ``app.shared.repo.get_document``). Para verificar en la interfaz se calcula el
  SHA-256 del archivo que sube el usuario; NO depende del descifrado del Módulo 2.

Las claves nunca se incluyen en el repositorio: se generan con
``python scripts/init_keys.py`` y ``keys/`` está en ``.gitignore``.
"""

from __future__ import annotations

import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import current_app, has_app_context

from app.config import Config

# Digest SHA-256 en hexadecimal: exactamente 64 caracteres [0-9a-fA-F].
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Salt de longitud igual al digest (recomendación habitual para RSA-PSS + SHA-256).
_PSS_PADDING = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.DIGEST_LENGTH,
)


def _keys_dir() -> Path:
    """Directorio de claves activo (config de la app o configuración global)."""
    if has_app_context():
        configured = current_app.config.get("KEYS_DIR")
        if configured:
            return Path(configured)
    return Path(Config.KEYS_DIR)


def _load_private_key() -> rsa.RSAPrivateKey:
    path = _keys_dir() / "rsa_private.pem"
    if not path.is_file():
        raise RuntimeError(
            "No existe la clave privada RSA en "
            f"{path}. Ejecuta: python scripts/init_keys.py"
        )
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise RuntimeError(f"La clave {path} no es una clave privada RSA válida.")
    return key


def _load_public_key() -> rsa.RSAPublicKey:
    keys_dir = _keys_dir()
    path = keys_dir / "rsa_public.pem"
    if path.is_file():
        key = serialization.load_pem_public_key(path.read_bytes())
        if not isinstance(key, rsa.RSAPublicKey):
            raise RuntimeError(f"La clave {path} no es una clave pública RSA válida.")
        return key

    # Tolerancia: derivar la pública de la privada si solo existe esa.
    return _load_private_key().public_key()


def _digest_from_hex(hash_hex: str) -> bytes:
    """Valida y convierte un SHA-256 hexadecimal a sus 32 bytes."""
    if not isinstance(hash_hex, str) or not _SHA256_HEX_RE.fullmatch(hash_hex):
        raise ValueError("El hash debe ser un SHA-256 hexadecimal de 64 caracteres.")
    return bytes.fromhex(hash_hex)


def sign_hash(hash_hex: str) -> bytes:
    """Firma un digest SHA-256 en hexadecimal usando la clave privada RSA-3072.

    Contrato:
        - Parámetros: hash_hex (str hexadecimal de 64 caracteres).
        - Retorno: signature (bytes) generada con RSA-PSS + SHA-256.

    Lanza ``ValueError`` si el hash no es un SHA-256 hexadecimal válido y
    ``RuntimeError`` si la clave privada no está disponible.
    """
    digest = _digest_from_hex(hash_hex)
    private_key = _load_private_key()
    return private_key.sign(digest, _PSS_PADDING, hashes.SHA256())


def verify_signature(hash_hex: str, signature: bytes) -> bool:
    """Verifica una firma digital RSA sobre un digest SHA-256 en hexadecimal.

    Contrato:
        - Parámetros: hash_hex (str hexadecimal), signature (bytes).
        - Retorno: True si la firma es válida; False en caso contrario.

    Un hash mal formado, una firma corrupta o una clave pública ausente se
    tratan como verificación fallida (False), nunca como acceso concedido.
    """
    try:
        digest = _digest_from_hex(hash_hex)
        if not isinstance(signature, (bytes, bytearray, memoryview)):
            return False
        public_key = _load_public_key()
        public_key.verify(
            bytes(signature), digest, _PSS_PADDING, hashes.SHA256()
        )
        return True
    except (InvalidSignature, ValueError, TypeError, OSError, RuntimeError):
        return False
