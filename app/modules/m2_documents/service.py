"""Servicio de documentos del Módulo 2 (Jerson).

Lógica de negocio para subir, descifrar y verificar integridad de documentos.
Usa exclusivamente:
- app.modules.m2_documents.crypto (cifrado/descifrado/hash)
- app.db.get_db (INSERT del registro de metadatos)
- app.shared.repo.get_user (validación opcional del gerente asignado)
- app.shared.constants.CLASSIFICATIONS

Formato de almacenamiento en disco:
- Cada documento se guarda como `storage/<uuid4_hex>.bin`.
- El archivo contiene únicamente el ciphertext AES-256-GCM (nonce + tag NO se
  concatenan al archivo: el nonce se guarda en la columna `documents.nonce`
  como hexadecimal, y el tag viaja dentro del propio ciphertext).
"""

from __future__ import annotations

import hmac
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from flask import current_app
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from app.db import get_db
from app.modules.m2_documents.crypto import (
    decrypt_bytes,
    encrypt_bytes,
    sha256_hex,
)
from app.shared.constants import CLASSIFICATIONS
from app.shared.repo import get_user


class DocumentIntegrityError(Exception):
    """Se lanza cuando el archivo cifrado fue alterado o no coincide con su hash."""


def _storage_dir() -> Path:
    """Directorio de almacenamiento configurado, creado si no existe."""
    base = Path(current_app.config["STORAGE_DIR"])
    base.mkdir(parents=True, exist_ok=True)
    return base.resolve()


def _safe_storage_path(stored_filename: str) -> Path:
    """Resuelve una ruta dentro de STORAGE_DIR, bloqueando path traversal."""
    if not stored_filename or Path(stored_filename).name != stored_filename:
        raise ValueError("stored_filename inválido.")
    base = _storage_dir()
    target = (base / stored_filename).resolve()
    if target.parent != base:
        raise ValueError("stored_filename fuera del directorio de almacenamiento.")
    return target


def storage_exists(document: dict[str, Any]) -> bool:
    """Indica si el archivo cifrado del documento existe en storage/."""
    try:
        return _safe_storage_path(document["stored_filename"]).is_file()
    except (KeyError, ValueError):
        return False


def save_uploaded_document(
    user: dict[str, Any] | None,
    file_storage: FileStorage | None,
    classification: str,
    assigned_manager_id: int | None = None,
) -> int:
    """Cifra y almacena un archivo subido, registrando sus metadatos.

    Pasos:
        1. Valida usuario, archivo y clasificación.
        2. Calcula SHA-256 del contenido en claro (integridad).
        3. Cifra con AES-256-GCM (nonce único de 12 bytes).
        4. Escribe el ciphertext en storage/<uuid>.bin.
        5. Inserta el registro en `documents` con nonce y sha256.

    Retorna el ID del documento recién creado.
    """
    if not isinstance(user, dict) or user.get("id") is None:
        raise ValueError("Se requiere un usuario autenticado para subir documentos.")

    clean_classification = (classification or "").strip()
    if clean_classification not in CLASSIFICATIONS:
        raise ValueError(
            f"Clasificación inválida: {clean_classification!r}. "
            f"Permitidas: {CLASSIFICATIONS}."
        )

    if file_storage is None or not file_storage.filename:
        raise ValueError("Debes seleccionar un archivo para subir.")

    original_filename = secure_filename(file_storage.filename) or "documento"
    plaintext = file_storage.read()
    if not plaintext:
        raise ValueError("El archivo está vacío.")

    manager_id: int | None = None
    if assigned_manager_id is not None:
        if get_user(int(assigned_manager_id)) is None:
            raise ValueError("El gerente asignado indicado no existe.")
        manager_id = int(assigned_manager_id)

    digest = sha256_hex(plaintext)
    nonce, ciphertext = encrypt_bytes(plaintext)

    stored_filename = f"{uuid.uuid4().hex}.bin"
    target = _safe_storage_path(stored_filename)
    target.write_bytes(ciphertext)

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO documents "
            "(owner_id, assigned_manager_id, department, classification, "
            "original_filename, stored_filename, nonce, sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                int(user["id"]),
                manager_id,
                str(user.get("department") or ""),
                clean_classification,
                original_filename,
                stored_filename,
                nonce.hex(),
                digest,
            ),
        )
        db.commit()
    except Exception:
        # Si falla el INSERT no dejamos ciphertext huérfano en disco.
        try:
            target.unlink()
        except OSError:
            pass
        raise

    return int(cursor.lastrowid)


def load_plaintext(document: dict[str, Any]) -> bytes:
    """Lee, descifra y valida el SHA-256 de un documento.

    Lanza:
        - FileNotFoundError si el archivo cifrado no existe.
        - DocumentIntegrityError si el tag GCM falla o el SHA-256 no coincide.
    """
    target = _safe_storage_path(document["stored_filename"])
    if not target.is_file():
        raise FileNotFoundError(
            f"Archivo cifrado no encontrado en storage/: {document['stored_filename']}"
        )

    ciphertext = target.read_bytes()
    try:
        nonce = bytes.fromhex(document["nonce"])
    except (KeyError, TypeError, ValueError) as exc:
        raise DocumentIntegrityError("Nonce almacenado inválido.") from exc

    try:
        plaintext = decrypt_bytes(nonce, ciphertext)
    except InvalidTag as exc:
        raise DocumentIntegrityError(
            "Etiqueta de autenticación GCM inválida: el archivo fue alterado."
        ) from exc

    computed = sha256_hex(plaintext)
    if not hmac.compare_digest(computed, str(document["sha256"])):
        raise DocumentIntegrityError(
            "El SHA-256 calculado no coincide con el registrado: contenido alterado."
        )

    return plaintext


def verify_document(document: dict[str, Any]) -> dict[str, Any]:
    """Verifica la integridad del archivo cifrado sin entregar su contenido.

    Retorna un dict con:
        exists, size, gcm_ok, sha256_ok, ok, computed_sha256,
        expected_sha256, error.
    """
    expected = str(document.get("sha256") or "")
    result: dict[str, Any] = {
        "exists": False,
        "size": None,
        "gcm_ok": False,
        "sha256_ok": False,
        "ok": False,
        "computed_sha256": None,
        "expected_sha256": expected,
        "error": None,
    }

    try:
        target = _safe_storage_path(document["stored_filename"])
    except (KeyError, ValueError) as exc:
        result["error"] = f"Ruta de almacenamiento inválida: {exc}"
        return result

    if not target.is_file():
        result["error"] = "Archivo cifrado no encontrado en storage/."
        return result

    result["exists"] = True
    result["size"] = target.stat().st_size
    ciphertext = target.read_bytes()

    try:
        nonce = bytes.fromhex(document["nonce"])
    except (KeyError, TypeError, ValueError):
        result["error"] = "Nonce almacenado inválido."
        return result

    try:
        plaintext = decrypt_bytes(nonce, ciphertext)
    except InvalidTag:
        result["error"] = "Etiqueta GCM inválida: el archivo fue alterado."
        return result

    result["gcm_ok"] = True
    computed = sha256_hex(plaintext)
    result["computed_sha256"] = computed
    result["sha256_ok"] = hmac.compare_digest(computed, expected)

    if not result["sha256_ok"]:
        result["error"] = "SHA-256 distinto: el contenido no coincide con el registrado."
        return result

    result["ok"] = True
    return result
