"""Contrato criptográfico del Módulo 2 (Documentos y cifrado - Jerson).

Firmas FIJAS (NO cambiar firma ni tipo de retorno):
- encrypt_bytes(plaintext: bytes) -> tuple[bytes, bytes]   # (nonce, ciphertext)
- decrypt_bytes(nonce: bytes, ciphertext: bytes) -> bytes
- sha256_hex(data: bytes) -> str

STUB INICIAL: lanzan NotImplementedError con mensaje claro.
Nota: los demás módulos leen metadatos con app.shared.repo.get_document(),
NUNCA importan este archivo.
"""

from __future__ import annotations


def encrypt_bytes(plaintext: bytes) -> tuple[bytes, bytes]:
    """Cifra bytes usando AES-256-GCM con la clave maestra en keys/.

    Contrato:
        - Parámetros: plaintext (bytes) en claro.
        - Retorno: tupla (nonce, ciphertext) en bytes; el ciphertext incluye el tag GCM.
        - Debe usar un nonce aleatorio único de 12 bytes por cada cifrado.

    TODO (Módulo 2 - Jerson): implementar con cryptography.hazmat.primitives.ciphers.aead.AESGCM.
    """
    raise NotImplementedError(
        "Módulo 2 pendiente: encrypt_bytes() aún no está implementado."
    )


def decrypt_bytes(nonce: bytes, ciphertext: bytes) -> bytes:
    """Descifra bytes cifrados con AES-256-GCM y valida la etiqueta de autenticación.

    Contrato:
        - Parámetros: nonce (bytes), ciphertext (bytes con tag GCM).
        - Retorno: plaintext (bytes).
        - Debe propagar/manejar InvalidTag si el archivo fue alterado.

    TODO (Módulo 2 - Jerson): implementar con AESGCM.
    """
    raise NotImplementedError(
        "Módulo 2 pendiente: decrypt_bytes() aún no está implementado."
    )


def sha256_hex(data: bytes) -> str:
    """Calcula el digest SHA-256 en hexadecimal en minúsculas.

    Contrato:
        - Parámetros: data (bytes).
        - Retorno: cadena hexadecimal de 64 caracteres.

    TODO (Módulo 2 - Jerson): implementar con hashlib.sha256.
    """
    raise NotImplementedError(
        "Módulo 2 pendiente: sha256_hex() aún no está implementado."
    )
