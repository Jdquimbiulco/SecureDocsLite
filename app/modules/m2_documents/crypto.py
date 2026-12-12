"""Contrato criptográfico del Módulo 2 (Documentos y cifrado - Jerson).

Firmas FIJAS (NO cambiar firma ni tipo de retorno):
- encrypt_bytes(plaintext: bytes) -> tuple[bytes, bytes]   # (nonce, ciphertext)
- decrypt_bytes(nonce: bytes, ciphertext: bytes) -> bytes
- sha256_hex(data: bytes) -> str

Implementación:
- AES-256-GCM (clave de 32 bytes) con nonce aleatorio único de 12 bytes.
- El ciphertext devuelto por AESGCM ya incluye la etiqueta de autenticación
  (tag) al final, por lo que no se almacena por separado.
- La clave maestra se lee de keys/aes_master.key (o del KEYS_DIR configurado
  en la app Flask). Si el archivo no existe se genera uno nuevo de forma
  idempotente para facilitar el desarrollo local y las pruebas aisladas.

Nota: los demás módulos leen metadatos con app.shared.repo.get_document(),
NUNCA importan este archivo.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILENAME = "aes_master.key"
NONCE_SIZE = 12
KEY_SIZE = 32


def _keys_dir() -> Path:
    """Devuelve el directorio de claves activo (config Flask o Config por defecto)."""
    try:
        from flask import current_app, has_app_context

        if has_app_context():
            configured = current_app.config.get("KEYS_DIR")
            if configured:
                return Path(configured)
    except Exception:  # pragma: no cover - contexto no disponible
        pass

    from app.config import Config

    return Path(Config.KEYS_DIR)


def _load_key() -> bytes:
    """Carga la clave maestra AES-256, generándola si aún no existe.

    Se valida estrictamente que mida 32 bytes (AES-256).
    """
    key_path = _keys_dir() / KEY_FILENAME
    if not key_path.exists():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_bytes(os.urandom(KEY_SIZE))
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            # Sistemas que no soportan chmod POSIX (p. ej. Windows).
            pass

    key = key_path.read_bytes()
    if len(key) != KEY_SIZE:
        raise ValueError(
            f"La clave maestra {key_path} debe medir {KEY_SIZE} bytes, "
            f"pero mide {len(key)}."
        )
    return key


def encrypt_bytes(plaintext: bytes) -> tuple[bytes, bytes]:
    """Cifra bytes usando AES-256-GCM con la clave maestra en keys/.

    Contrato:
        - Parámetros: plaintext (bytes) en claro.
        - Retorno: tupla (nonce, ciphertext) en bytes; el ciphertext incluye el tag GCM.
        - Usa un nonce aleatorio único de 12 bytes por cada cifrado.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext debe ser bytes.")

    key = _load_key()
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, bytes(plaintext), None)
    return nonce, ciphertext


def decrypt_bytes(nonce: bytes, ciphertext: bytes) -> bytes:
    """Descifra bytes cifrados con AES-256-GCM y valida la etiqueta de autenticación.

    Contrato:
        - Parámetros: nonce (bytes de 12), ciphertext (bytes con tag GCM).
        - Retorno: plaintext (bytes).
        - Propaga cryptography.exceptions.InvalidTag si el archivo fue alterado.
    """
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
        raise ValueError(f"El nonce debe medir exactamente {NONCE_SIZE} bytes.")
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("ciphertext debe ser bytes.")

    key = _load_key()
    return AESGCM(key).decrypt(bytes(nonce), bytes(ciphertext), None)


def sha256_hex(data: bytes) -> str:
    """Calcula el digest SHA-256 en hexadecimal en minúsculas.

    Contrato:
        - Parámetros: data (bytes).
        - Retorno: cadena hexadecimal de 64 caracteres.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data debe ser bytes.")
    return hashlib.sha256(bytes(data)).hexdigest()
