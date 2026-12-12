"""Contrato de firma digital RSA del Módulo 4 (Firma RSA y TLS - JaGuaquin).

Firmas FIJAS (NO cambiar firma ni tipo de retorno):
- sign_hash(hash_hex: str) -> bytes
- verify_signature(hash_hex: str, signature: bytes) -> bool

STUB INICIAL: lanzan NotImplementedError con mensaje claro.
Nota: este módulo firma el `sha256` YA guardado en la tabla `documents`
(vía app.shared.repo.get_document). Para verificar, calcula el SHA-256 del
archivo que se le sube; NO depende del descifrado del Módulo 2.
"""

from __future__ import annotations


def sign_hash(hash_hex: str) -> bytes:
    """Firma un digest SHA-256 en hexadecimal usando la clave privada RSA-3072.

    Contrato:
        - Parámetros: hash_hex (str hexadecimal de 64 caracteres).
        - Retorno: signature (bytes) generada con RSA-PSS + SHA-256.

    TODO (Módulo 4 - JaGuaquin): implementar cargando keys/rsa_private.pem.
    """
    raise NotImplementedError(
        "Módulo 4 pendiente: sign_hash() aún no está implementado."
    )


def verify_signature(hash_hex: str, signature: bytes) -> bool:
    """Verifica una firma digital RSA sobre un digest SHA-256 en hexadecimal.

    Contrato:
        - Parámetros: hash_hex (str hexadecimal), signature (bytes).
        - Retorno: True si la firma es válida; False en caso contrario.

    TODO (Módulo 4 - JaGuaquin): implementar cargando keys/rsa_public.pem.
    """
    raise NotImplementedError(
        "Módulo 4 pendiente: verify_signature() aún no está implementado."
    )
