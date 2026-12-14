"""SecureDocs Lite - Configuración compartida (CONGELADO).

Cualquier cambio en este archivo requiere acuerdo previo de todo el equipo.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    """Configuración base de Flask cargada desde variables de entorno."""

    SECRET_KEY: str = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    DATABASE_PATH: str = os.environ.get(
        "DATABASE_PATH", str(BASE_DIR / "instance" / "securedocs.db")
    )
    KEYS_DIR: str = os.environ.get("KEYS_DIR", str(BASE_DIR / "keys"))
    STORAGE_DIR: str = os.environ.get("STORAGE_DIR", str(BASE_DIR / "storage"))
    SCHEMA_PATH: str = str(BASE_DIR / "schema.sql")

    # Seguridad básica de cookies de sesión
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"
    SESSION_COOKIE_SECURE: bool = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"

    # Límite de tamaño de subida (10 MB)
    MAX_CONTENT_LENGTH: int = 10 * 1024 * 1024

    # Protección CSRF con Flask-WTF (el token CSRF sigue siendo obligatorio;
    # se desactiva la exigencia estricta de Referer en HTTPS local autofirmado)
    WTF_CSRF_ENABLED: bool = True
    WTF_CSRF_SSL_STRICT: bool = False
