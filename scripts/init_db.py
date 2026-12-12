"""Inicializa la base de datos SQLite instance/securedocs.db desde schema.sql."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from app.config import Config  # noqa: E402
from app.db import init_db_from_schema  # noqa: E402


def main() -> None:
    db_path = Path(Config.DATABASE_PATH)
    schema_path = Path(Config.SCHEMA_PATH)
    init_db_from_schema(db_path, schema_path)
    print(f"[OK] Base de datos inicializada en: {db_path}")


if __name__ == "__main__":
    main()
