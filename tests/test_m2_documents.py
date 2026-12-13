"""Pruebas del Módulo 2: Documentos y cifrado (Jerson).

Casos asignados: P04, P05.
"""

from __future__ import annotations

import hashlib
import os
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from typing import Iterator

import pytest

from app.db import get_db
from app.shared.repo import get_document

PLAINTEXT = (
    b"Contenido confidencial de SecureDocs Lite para la prueba de cifrado.\n"
    b"Linea repetida varias veces para que el texto plano sea detectable.\n"
) * 3


@contextmanager
def login_as(username: str) -> Iterator[None]:
    """Simula la sesión usando DEV_FAKE_USER (contrato del Módulo 1)."""
    previous = os.environ.get("DEV_FAKE_USER")
    os.environ["DEV_FAKE_USER"] = username
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("DEV_FAKE_USER", None)
        else:
            os.environ["DEV_FAKE_USER"] = previous


def _upload_document(client, classification: str = "interno") -> int:
    """Sube un archivo de prueba y devuelve el ID del documento creado."""
    response = client.post(
        "/documents/upload",
        data={
            "file": (BytesIO(PLAINTEXT), "secreto_prueba.txt"),
            "classification": classification,
        },
        content_type="multipart/form-data",
    )
    assert response.status_code in (302, 303), response.get_data(as_text=True)

    location = response.headers.get("Location", "")
    assert "/documents/" in location
    doc_id = int(location.rstrip("/").rsplit("/", 1)[-1])
    return doc_id


def _stored_path(app, doc: dict) -> Path:
    return Path(app.config["STORAGE_DIR"]) / doc["stored_filename"]


@pytest.mark.caso(id="P04", objetivo="Subida, cifrado AES-256-GCM en disco y descarga íntegra")
def test_p04_cifrado_y_descarga_integra(app, client):
    """Objetivo: Comprobar que un archivo subido se almacena cifrado y se descarga idéntico."""
    with login_as("empleado1"):
        doc_id = _upload_document(client, classification="interno")

        with app.app_context():
            doc = get_document(doc_id)
        assert doc is not None
        assert doc["sha256"] == hashlib.sha256(PLAINTEXT).hexdigest()
        assert len(bytes.fromhex(doc["nonce"])) == 12

        stored = _stored_path(app, doc)
        raw = stored.read_bytes()
        assert raw != PLAINTEXT
        assert PLAINTEXT not in raw
        assert len(raw) >= len(PLAINTEXT)

        download = client.get(f"/documents/{doc_id}/download")
        assert download.status_code == 200
        assert download.data == PLAINTEXT
        assert hashlib.sha256(download.data).hexdigest() == doc["sha256"]


@pytest.mark.caso(id="P05", objetivo="Detección de manipulación en archivo cifrado (GCM y SHA-256)")
def test_p05_deteccion_manipulacion(app, client):
    """Objetivo: Comprobar que modificar 1 byte en el archivo cifrado es detectado."""
    # La carga corresponde al rol empleado según la matriz RBAC de M3.
    with login_as("empleado1"):
        doc_id = _upload_document(client, classification="confidencial")

        with app.app_context():
            doc = get_document(doc_id)
            assert doc is not None

        stored = _stored_path(app, doc)
        data = bytearray(stored.read_bytes())
        data[0] ^= 0xFF
        stored.write_bytes(data)

        verify = client.get(f"/documents/{doc_id}/verify-integrity")
        assert verify.status_code == 200
        body = verify.get_data(as_text=True).lower()
        assert "comprometida" in body
        assert "íntegro" not in body

        download = client.get(f"/documents/{doc_id}/download")
        assert download.status_code == 409
        assert download.data != PLAINTEXT

        with app.app_context():
            db = get_db()
            failed = db.execute(
                "SELECT COUNT(*) AS n FROM audit_log "
                "WHERE action = 'verify_integrity' AND resource = ? AND result = 'FAILED'",
                (f"document:{doc_id}",),
            ).fetchone()
            assert failed["n"] >= 1
