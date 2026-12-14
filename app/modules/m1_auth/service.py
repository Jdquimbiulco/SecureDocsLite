"""Servicio del Módulo 1: Usuarios y autenticación (Juan).

Contratos FIJOS que consumen otros módulos (NO cambiar firma ni retorno):
- current_user() -> dict[str, Any] | None
- login_required(view) -> Callable
- create_user(username: str, password: str, role: str, department: str) -> int

Implementación real:
- Hash y verificación de contraseñas con Argon2 (argon2-cffi).
- Generación y verificación de códigos TOTP con pyotp.
- Generación de código QR en base64 PNG con qrcode[pil].
- Mantiene soporte de DEV_FAKE_USER únicamente si la variable de entorno
  está definida de forma explícita, para no romper a los demás módulos en paralelo.
"""

from __future__ import annotations

import base64
import functools
import io
import os
import sqlite3
import threading
import time
from typing import Any, Callable

import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import redirect, session, url_for

from app.db import get_db
from app.shared.constants import ROLES
from app.shared.repo import get_user, get_user_by_username

_ph = PasswordHasher()

ISSUER_NAME = "SecureDocs Lite"
MIN_PASSWORD_LENGTH = 8

# Hash ficticio para mitigar enumeración de usuarios por timing cuando el username no existe.
_DUMMY_HASH = _ph.hash("DummyTimingMitigationPassword!123")


def _sanitize_user(row: dict[str, Any] | None) -> dict[str, Any] | None:
    """Devuelve solo los campos públicos del contrato de usuario."""
    if row is None:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "department": row["department"],
    }


def current_user() -> dict[str, Any] | None:
    """Devuelve el usuario autenticado actual o None.

    Contrato de retorno:
        {"id": int, "username": str, "role": str, "department": str} | None

    Nota de desarrollo:
        Si DEV_FAKE_USER está definido en el entorno, devuelve ese usuario
        leído desde SQLite (útil para que M2, M3 y M4 trabajen en paralelo).
    """
    fake_username = os.environ.get("DEV_FAKE_USER", "").strip()
    if fake_username:
        return _sanitize_user(get_user_by_username(fake_username))

    user_id = session.get("user_id")
    if user_id is None:
        return None
    return _sanitize_user(get_user(int(user_id)))


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Decorador que exige un usuario autenticado.

    Si no hay sesión activa (ni DEV_FAKE_USER), redirige a /auth/login.
    """

    @functools.wraps(view)
    def wrapped_view(*args: Any, **kwargs: Any) -> Any:
        if current_user() is None:
            return redirect(url_for("m1_auth.login"))
        return view(*args, **kwargs)

    return wrapped_view


def create_user(username: str, password: str, role: str, department: str) -> int:
    """Crea un usuario con hash Argon2 y secreto TOTP y devuelve su ID.

    Contrato:
        - Parámetros: username, password (texto plano), role ('admin'|'gerente'|'empleado'), department.
        - Retorno: id (int) del usuario recién creado.
    """
    clean_username = username.strip()
    clean_department = department.strip()
    clean_role = role.strip()

    if not clean_username:
        raise ValueError("El nombre de usuario no puede estar vacío.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"La contraseña debe tener al menos {MIN_PASSWORD_LENGTH} caracteres."
        )
    if clean_role not in ROLES:
        raise ValueError(f"Rol inválido: {clean_role!r}. Permitidos: {ROLES}.")
    if not clean_department:
        raise ValueError("El departamento no puede estar vacío.")

    password_hash = _ph.hash(password)
    totp_secret = pyotp.random_base32()

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (username, password_hash, role, department, totp_secret) "
            "VALUES (?, ?, ?, ?, ?)",
            (clean_username, password_hash, clean_role, clean_department, totp_secret),
        )
        db.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"El usuario {clean_username!r} ya existe.") from exc

    return int(cursor.lastrowid)


def verify_credentials(username: str, password: str) -> dict[str, Any] | None:
    """Verifica usuario y contraseña usando Argon2.

    Devuelve la fila completa del usuario si es válida, o None en caso contrario.
    Si el hash requiere rehash (cambio de parámetros de Argon2), lo actualiza.
    """
    clean_username = username.strip()
    if not clean_username or not password:
        return None

    user = get_user_by_username(clean_username)
    if user is None:
        # Ejecutar una verificación ficticia para igualar tiempos de respuesta.
        try:
            _ph.verify(_DUMMY_HASH, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            pass
        return None

    try:
        _ph.verify(user["password_hash"], password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return None

    if _ph.check_needs_rehash(user["password_hash"]):
        new_hash = _ph.hash(password)
        db = get_db()
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_hash, user["id"]),
        )
        db.commit()
        user["password_hash"] = new_hash

    return user


_TOTP_LOCK = threading.Lock()
_USED_TOTP_CODES: dict[tuple[int, str, str], float] = {}
_TOTP_REPLAY_TTL_SECONDS = 90.0


def verify_totp_code(
    totp_secret: str,
    code: str,
    user_id: int | None = None,
) -> bool:
    """Valida un código TOTP de 6 dígitos y evita su reutilización (anti-replay)."""
    clean_code = code.strip().replace(" ", "")
    if not clean_code.isdigit() or len(clean_code) != 6:
        return False
    totp = pyotp.TOTP(totp_secret)
    if not totp.verify(clean_code, valid_window=1):
        return False

    if user_id is not None:
        now = time.monotonic()
        key = (int(user_id), totp_secret, clean_code)
        with _TOTP_LOCK:
            expired = [k for k, exp in _USED_TOTP_CODES.items() if exp <= now]
            for k in expired:
                del _USED_TOTP_CODES[k]
            if key in _USED_TOTP_CODES:
                return False
            _USED_TOTP_CODES[key] = now + _TOTP_REPLAY_TTL_SECONDS

    return True


def get_totp_provisioning_uri(username: str, totp_secret: str) -> str:
    """Genera la URI otpauth:// estándar para aplicaciones autenticadoras."""
    return pyotp.TOTP(totp_secret).provisioning_uri(
        name=username,
        issuer_name=ISSUER_NAME,
    )


def generate_qr_data_uri(provisioning_uri: str) -> str:
    """Genera una imagen PNG del código QR codificada como data URI base64."""
    img = qrcode.make(provisioning_uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def list_users() -> list[dict[str, Any]]:
    """Lista los usuarios sin exponer password_hash ni totp_secret."""
    db = get_db()
    rows = db.execute(
        "SELECT id, username, role, department, created_at "
        "FROM users ORDER BY id ASC"
    ).fetchall()
    return [dict(row) for row in rows]
