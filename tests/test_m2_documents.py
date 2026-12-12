"""Pruebas del Módulo 2: Documentos y cifrado (Jerson).

Casos asignados: P04, P05.
Al completar el módulo, quitar los decoradores @pytest.mark.skip e implementar los asserts.
"""

from __future__ import annotations

import pytest


@pytest.mark.caso(id="P04", objetivo="Subida, cifrado AES-256-GCM en disco y descarga íntegra")
@pytest.mark.skip(reason="pendiente módulo 2")
def test_p04_cifrado_y_descarga_integra(client):
    """Objetivo: Comprobar que un archivo subido se almacena cifrado y se descarga idéntico.

    Pasos:
        1. Subir un archivo de prueba por POST /documents/upload.
        2. Leer el archivo almacenado en storage/ y verificar que no contiene el texto plano.
        3. Descargar el archivo desde /documents/<id>/download.
    Resultado esperado:
        - El contenido en disco está cifrado con AES-256-GCM (sin texto en claro).
        - El archivo descargado coincide byte a byte y su SHA-256 coincide con la BD.
    """
    pass


@pytest.mark.caso(id="P05", objetivo="Detección de manipulación en archivo cifrado (GCM y SHA-256)")
@pytest.mark.skip(reason="pendiente módulo 2")
def test_p05_deteccion_manipulacion(client):
    """Objetivo: Comprobar que modificar 1 byte en el archivo cifrado es detectado.

    Pasos:
        1. Subir un archivo de prueba.
        2. Alterar 1 byte del archivo cifrado en storage/ (equivalente a scripts/tamper.py).
        3. Invocar /documents/<id>/verify-integrity o /documents/<id>/download.
    Resultado esperado:
        - Se detecta la alteración (falla tag GCM / SHA-256 distinto).
        - No se entrega contenido corrupto y se registra en audit_log.
    """
    pass
