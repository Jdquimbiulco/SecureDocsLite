"""Pruebas del Módulo 4: Firma RSA, HTTPS y Wireshark (JaGuaquin).

Casos asignados: P06, P07.
P10 (captura TLS con Wireshark) es una prueba manual documentada en
docs/modulo-4-firma-https.md y en docs/evidencias/.
"""

from __future__ import annotations

import hashlib
import io
import os
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.db import get_db
from app.modules.m4_signing_tls.signing import sign_hash, verify_signature
from app.shared.repo import get_document


@contextmanager
def login_as(client, username: str):
    previous = os.environ.get("DEV_FAKE_USER")
    os.environ["DEV_FAKE_USER"] = username
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("DEV_FAKE_USER", None)
        else:
            os.environ["DEV_FAKE_USER"] = previous


def _ensure_rsa_keys(app) -> None:
    """Genera un par RSA-3072 temporal en el KEYS_DIR del fixture de pruebas."""
    keys_dir = Path(app.config["KEYS_DIR"])
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / "rsa_private.pem"
    pub_path = keys_dir / "rsa_public.pem"
    if priv_path.is_file() and pub_path.is_file():
        return

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    priv_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _finanzas_doc(app) -> dict:
    """Documento semilla confidencial de Finanzas asignado al gerente (id=2)."""
    with app.app_context():
        row = get_db().execute(
            "SELECT id FROM documents WHERE stored_filename = ?",
            ("seed_finanzas_presupuesto.bin",),
        ).fetchone()
        doc = get_document(int(row["id"]))
    assert doc is not None
    assert doc["assigned_manager_id"] == 2
    return doc


@pytest.mark.caso(id="P06", objetivo="Firma RSA-3072 y verificación exitosa sobre hash SHA-256")
def test_p06_firma_rsa_valida(app, client):
    """Objetivo: Verificar que sign_hash() genera una firma válida verificable con la clave pública.

    Pasos:
        1. Tomar el hash SHA-256 de un documento (shared/repo.py).
        2. Firmarlo con sign_hash(hash_hex).
        3. Verificarlo con verify_signature(hash_hex, signature).
        4. Firmar desde /signatures/<doc_id>/sign y verificar por la ruta.
    Resultado esperado:
        - verify_signature() devuelve True.
        - La firma se persiste en la tabla signatures con signer_id y signed_hash.
    """
    _ensure_rsa_keys(app)
    doc = _finanzas_doc(app)

    # Contrato criptográfico directo.
    with app.app_context():
        signature = sign_hash(doc["sha256"])
        assert isinstance(signature, bytes) and len(signature) > 0
        assert verify_signature(doc["sha256"], signature) is True
        # Un hash distinto con la misma firma no debe validar.
        assert verify_signature("0" * 64, signature) is False

    # Persistencia a través de la ruta HTTP (solo gerente asignado).
    with login_as(client, "gerente"):
        resp = client.post(f"/signatures/{doc['id']}/sign")
        assert resp.status_code in (302, 303)

        resp = client.post(
            f"/signatures/{doc['id']}/verify", data={"mode": "stored"}
        )
        assert resp.status_code == 200
        assert "Firma válida" in resp.get_data(as_text=True)

    with app.app_context():
        row = get_db().execute(
            "SELECT signer_id, signed_hash, signature FROM signatures "
            "WHERE document_id = ? ORDER BY id DESC LIMIT 1",
            (doc["id"],),
        ).fetchone()
        assert row is not None
        assert row["signer_id"] == 2
        assert row["signed_hash"] == doc["sha256"]
        assert verify_signature(doc["sha256"], bytes(row["signature"])) is True


@pytest.mark.caso(id="P07", objetivo="Rechazo de firma RSA cuando el archivo o hash es alterado")
def test_p07_firma_rsa_invalida_tras_alteracion(app, client):
    """Objetivo: Verificar que alterar el hash/archivo invalida la firma digital.

    Pasos:
        1. Firmar el hash original de un documento.
        2. Modificar 1 byte del contenido y recalcular el hash SHA-256.
        3. Ejecutar verify_signature(hash_alterado, signature_original).
    Resultado esperado:
        - verify_signature() devuelve False y la ruta reporta firma no válida.
    """
    _ensure_rsa_keys(app)
    doc = _finanzas_doc(app)
    original_content = b"seed-doc-finanzas-confidencial"
    tampered_content = b"seed-doc-finanzas-confidencialX"  # 1 byte alterado
    assert hashlib.sha256(original_content).hexdigest() == doc["sha256"]
    altered_hash = hashlib.sha256(tampered_content).hexdigest()

    with app.app_context():
        signature = sign_hash(doc["sha256"])
        assert verify_signature(doc["sha256"], signature) is True
        assert verify_signature(altered_hash, signature) is False

    # Flujo HTTP: firmar, luego verificar el archivo alterado (P07).
    with login_as(client, "gerente"):
        assert client.post(f"/signatures/{doc['id']}/sign").status_code in (302, 303)

        # El archivo original se verifica correctamente.
        ok = client.post(
            f"/signatures/{doc['id']}/verify",
            data={"mode": "file", "file": (io.BytesIO(original_content), "original.bin")},
            content_type="multipart/form-data",
        )
        assert ok.status_code == 200
        assert "Firma válida" in ok.get_data(as_text=True)

        # Un solo byte alterado invalida la firma.
        bad = client.post(
            f"/signatures/{doc['id']}/verify",
            data={"mode": "file", "file": (io.BytesIO(tampered_content), "alterado.bin")},
            content_type="multipart/form-data",
        )
        assert bad.status_code == 200
        assert "Firma no válida" in bad.get_data(as_text=True)

    with app.app_context():
        failed = get_db().execute(
            "SELECT COUNT(*) AS n FROM audit_log "
            "WHERE action = 'verify_signature' AND result = 'FAILED' "
            "AND resource = ?",
            (f"document:{doc['id']}",),
        ).fetchone()
    assert failed["n"] >= 1
