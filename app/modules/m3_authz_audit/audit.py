"""Registro de auditoría del Módulo 3 (Erickoso).

Contrato FIJO (funcional desde el día 1):
- log(action: str, resource: str, result: str, detail: str = "", username: str | None = None) -> int
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.db import get_db
from app.shared.constants import RESULTS


def log(
    action: str,
    resource: str,
    result: str,
    detail: str = "",
    username: str | None = None,
) -> int:
    """Inserta un evento de auditoría en la tabla audit_log y devuelve su ID.

    Contrato:
        - action: idealmente uno de app.shared.constants.ACTIONS (o evento de auth).
        - resource: identificador del recurso (p. ej. "document:1", "users", "audit").
        - result: uno de ("ALLOWED", "DENIED", "FAILED").
        - detail: texto breve descriptivo (nunca contraseñas ni secretos).
        - username: nombre de usuario asociado (None si es anónimo).
    """
    normalized_result = result.upper()
    if normalized_result not in RESULTS:
        raise ValueError(
            f"Resultado de auditoría inválido: {result!r}. Valores permitidos: {RESULTS}"
        )

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    db = get_db()
    cursor = db.execute(
        "INSERT INTO audit_log (timestamp, username, action, resource, result, detail) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (timestamp, username, action, str(resource), normalized_result, detail),
    )
    db.commit()
    return int(cursor.lastrowid)
