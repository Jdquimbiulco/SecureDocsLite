"""Pruebas del Módulo 4: Firma RSA, HTTPS y Wireshark (JaGuaquin).

Casos asignados: P06, P07.
Nota: P10 (captura TLS con Wireshark) es una prueba manual documentada en docs/modulo-4-firma-https.md.
Al completar el módulo, quitar los decoradores @pytest.mark.skip e implementar los asserts.
"""

from __future__ import annotations

import pytest


@pytest.mark.caso(id="P06", objetivo="Firma RSA-3072 y verificación exitosa sobre hash SHA-256")
@pytest.mark.skip(reason="pendiente módulo 4")
def test_p06_firma_rsa_valida(client):
    """Objetivo: Verificar que sign_hash() genera una firma válida verificable con la clave pública.

    Pasos:
        1. Tomar el hash SHA-256 de un documento (p. ej. desde shared/repo.py).
        2. Firmarlo con sign_hash(hash_hex).
        3. Verificarlo con verify_signature(hash_hex, signature).
    Resultado esperado:
        - verify_signature() devuelve True.
        - La firma se persiste en la tabla signatures con signer_id y signed_hash.
    """
    pass


@pytest.mark.caso(id="P07", objetivo="Rechazo de firma RSA cuando el archivo o hash es alterado")
@pytest.mark.skip(reason="pendiente módulo 4")
def test_p07_firma_rsa_invalida_tras_alteracion(client):
    """Objetivo: Verificar que alterar el hash/archivo invalida la firma digital.

    Pasos:
        1. Firmar el hash original de un documento.
        2. Modificar 1 byte del contenido y recalcular el hash SHA-256.
        3. Ejecutar verify_signature(hash_alterado, signature_original).
    Resultado esperado:
        - verify_signature() devuelve False.
    """
    pass
