"""SecureDocs Lite - Gestión de conexión SQLite (CONGELADO).

Cualquier cambio en este archivo requiere acuerdo previo de todo el equipo.
Garantiza que PRAGMA foreign_keys = ON esté activo en cada conexión.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from flask import Flask, current_app, g


def get_db() -> sqlite3.Connection:
    """Devuelve la conexión SQLite asociada al contexto de la petición actual."""
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(exception: BaseException | None = None) -> None:
    """Cierra la conexión SQLite al finalizar el contexto de aplicación."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db_from_schema(db_path: str | Path, schema_path: str | Path) -> None:
    """Crea o inicializa una base de datos SQLite ejecutando schema.sql."""
    db_file = Path(db_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    schema_sql = Path(schema_path).read_text(encoding="utf-8")

    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(schema_sql)
        conn.commit()
    finally:
        conn.close()


def init_app(app: Flask) -> None:
    """Registra el cierre automático de conexión en la app Flask."""
    app.teardown_appcontext(close_db)
