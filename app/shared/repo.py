"""Repositorio compartido de consultas simples (CONGELADO).

Cualquier cambio en este archivo requiere acuerdo previo de todo el equipo.
Solo contiene SELECTs e INSERTs parametrizados simples; no incluye lógica
de autenticación, cifrado, autorización ni firma.
"""

from __future__ import annotations

from typing import Any

from app.db import get_db


def _row_to_dict(row: Any) -> dict[str, Any] | None:
    """Convierte un sqlite3.Row en dict plano, o devuelve None."""
    if row is None:
        return None
    return dict(row)


def get_user(user_id: int) -> dict[str, Any] | None:
    """Obtiene un usuario por su ID."""
    db = get_db()
    row = db.execute(
        "SELECT id, username, password_hash, role, department, totp_secret, created_at "
        "FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return _row_to_dict(row)


def get_user_by_username(username: str) -> dict[str, Any] | None:
    """Obtiene un usuario por su nombre de usuario."""
    db = get_db()
    row = db.execute(
        "SELECT id, username, password_hash, role, department, totp_secret, created_at "
        "FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    return _row_to_dict(row)


def get_document(document_id: int) -> dict[str, Any] | None:
    """Obtiene los metadatos de un documento por su ID."""
    db = get_db()
    row = db.execute(
        "SELECT id, owner_id, assigned_manager_id, department, classification, "
        "original_filename, stored_filename, nonce, sha256, created_at "
        "FROM documents WHERE id = ?",
        (document_id,),
    ).fetchone()
    return _row_to_dict(row)


def list_documents() -> list[dict[str, Any]]:
    """Lista los metadatos de todos los documentos ordenados por fecha descendente."""
    db = get_db()
    rows = db.execute(
        "SELECT id, owner_id, assigned_manager_id, department, classification, "
        "original_filename, stored_filename, nonce, sha256, created_at "
        "FROM documents ORDER BY id DESC"
    ).fetchall()
    return [dict(row) for row in rows]


def has_explicit_access(document_id: int, user_id: int) -> bool:
    """Indica si un usuario tiene acceso explícito en la tabla document_access."""
    db = get_db()
    row = db.execute(
        "SELECT 1 FROM document_access WHERE document_id = ? AND user_id = ? LIMIT 1",
        (document_id, user_id),
    ).fetchone()
    return row is not None
