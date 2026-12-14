"""Pruebas del Módulo 1: Usuarios y autenticación (Juan).

Casos asignados: P01, P02, P03.
"""

from __future__ import annotations

import pyotp
import pytest

from app.db import get_db
from app.modules.m1_auth.service import create_user, current_user
from app.shared.repo import get_user_by_username
from scripts.seed import DEV_PASSWORD


@pytest.mark.caso(id="P01", objetivo="Login válido con contraseña Argon2 y verificación TOTP")
def test_p01_login_valido_con_totp(app, client, monkeypatch):
    """Objetivo: Verificar que un usuario válido con contraseña y TOTP correctos inicia sesión.

    Pasos:
        1. Enviar POST /auth/login con usuario y contraseña válidos (sembrados).
        2. Enviar POST /auth/mfa con un código TOTP válido generado con pyotp.
        3. Acceder a /documents/ y verificar sesión activa y evento ALLOWED.
    Resultado esperado:
        - Redirección correcta tras login y MFA.
        - Sesión activa con current_user() no nulo.
        - Evento ALLOWED registrado en audit_log.
    """
    monkeypatch.delenv("DEV_FAKE_USER", raising=False)

    # Paso 1: primer factor (Argon2)
    resp_login = client.post(
        "/auth/login",
        data={"username": "admin", "password": DEV_PASSWORD},
        follow_redirects=False,
    )
    assert resp_login.status_code == 302
    assert "/auth/mfa" in resp_login.headers["Location"]

    # Todavía no debe estar autenticado antes de completar MFA
    with client.session_transaction() as sess:
        assert "user_id" not in sess
        assert "pending_user_id" in sess

    # Paso 2: segundo factor (TOTP)
    with app.app_context():
        admin_row = get_user_by_username("admin")
        assert admin_row is not None
        valid_code = pyotp.TOTP(admin_row["totp_secret"]).now()

    resp_mfa = client.post(
        "/auth/mfa",
        data={"totp_code": valid_code},
        follow_redirects=False,
    )
    assert resp_mfa.status_code == 302
    assert "/documents/" in resp_mfa.headers["Location"]

    # Paso 3: verificar sesión activa y auditoría
    with client.session_transaction() as sess:
        assert "user_id" in sess
        assert "pending_user_id" not in sess

    with app.test_request_context():
        with client.session_transaction() as sess:
            uid = sess["user_id"]
        assert uid == admin_row["id"]

    resp_docs = client.get("/documents/")
    assert resp_docs.status_code == 200

    with app.app_context():
        ev = get_db().execute(
            "SELECT username, action, result FROM audit_log "
            "WHERE username = 'admin' AND action = 'login' AND result = 'ALLOWED' "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert ev is not None
        assert ev["result"] == "ALLOWED"


@pytest.mark.caso(id="P02", objetivo="Rechazo de login con contraseña incorrecta y auditoría FAILED")
def test_p02_login_contrasena_incorrecta(app, client, monkeypatch):
    """Objetivo: Verificar que una contraseña incorrecta impide el acceso y deja rastro.

    Pasos:
        1. Enviar POST /auth/login con usuario válido y contraseña inválida.
        2. Verificar que no se crea sesión activa.
        3. Consultar audit_log.
    Resultado esperado:
        - No se inicia sesión ni se redirige a la zona privada.
        - Se registra un evento con result='FAILED' en audit_log.
    """
    monkeypatch.delenv("DEV_FAKE_USER", raising=False)

    resp = client.post(
        "/auth/login",
        data={"username": "admin", "password": "ContraseñaEquivocada!"},
        follow_redirects=False,
    )
    assert resp.status_code == 401
    assert "Usuario o contraseña incorrectos" in resp.get_data(as_text=True)

    with client.session_transaction() as sess:
        assert "user_id" not in sess
        assert "pending_user_id" not in sess

    with app.app_context():
        ev = get_db().execute(
            "SELECT username, action, result FROM audit_log "
            "WHERE username = 'admin' AND action = 'login' AND result = 'FAILED' "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert ev is not None
        assert ev["result"] == "FAILED"


@pytest.mark.caso(id="P03", objetivo="Rechazo de código TOTP inválido en verificación MFA")
def test_p03_totp_invalido(app, client, monkeypatch):
    """Objetivo: Verificar que un código TOTP incorrecto bloquea el inicio de sesión.

    Pasos:
        1. Autenticar el primer factor en POST /auth/login.
        2. Enviar POST /auth/mfa con un código incorrecto.
        3. Intentar acceder a una ruta protegida (/auth/mfa/setup).
    Resultado esperado:
        - Se rechaza el código TOTP y la sesión permanece sin autenticar.
        - Se registra el evento FAILED en audit_log.
    """
    monkeypatch.delenv("DEV_FAKE_USER", raising=False)

    resp_login = client.post(
        "/auth/login",
        data={"username": "empleado1", "password": DEV_PASSWORD},
        follow_redirects=False,
    )
    assert resp_login.status_code == 302

    with app.app_context():
        user_row = get_user_by_username("empleado1")
        assert user_row is not None
        valid_now = pyotp.TOTP(user_row["totp_secret"]).now()
        bad_code = "000000" if valid_now != "000000" else "999999"

    resp_mfa = client.post(
        "/auth/mfa",
        data={"totp_code": bad_code},
        follow_redirects=False,
    )
    assert resp_mfa.status_code == 401
    assert "Código TOTP inválido" in resp_mfa.get_data(as_text=True)

    with client.session_transaction() as sess:
        assert "user_id" not in sess

    # Ruta protegida con @login_required debe redirigir a /auth/login
    resp_protected = client.get("/auth/mfa/setup", follow_redirects=False)
    assert resp_protected.status_code == 302
    assert "/auth/login" in resp_protected.headers["Location"]

    with app.app_context():
        ev = get_db().execute(
            "SELECT username, action, result FROM audit_log "
            "WHERE username = 'empleado1' AND action = 'mfa_verify' AND result = 'FAILED' "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert ev is not None
        assert ev["result"] == "FAILED"


def test_create_user_y_admin_users(app, client, monkeypatch):
    """Verifica el contrato create_user() y la vista /admin/users con sesión real."""
    monkeypatch.delenv("DEV_FAKE_USER", raising=False)

    with app.app_context():
        new_id = create_user("nuevo_usuario", "ClaveSegura123!", "empleado", "TI")
        assert isinstance(new_id, int)
        row = get_user_by_username("nuevo_usuario")
        assert row is not None
        assert row["password_hash"].startswith("$argon2")
        assert row["role"] == "empleado"
        assert row["department"] == "TI"

        with pytest.raises(ValueError):
            create_user("nuevo_usuario", "ClaveSegura123!", "empleado", "TI")
        with pytest.raises(ValueError):
            create_user("otro_invalido", "ClaveSegura123!", "superadmin", "TI")

    # Iniciar sesión como admin
    client.post("/auth/login", data={"username": "admin", "password": DEV_PASSWORD})
    with app.app_context():
        admin_row = get_user_by_username("admin")
        code = pyotp.TOTP(admin_row["totp_secret"]).now()
    client.post("/auth/mfa", data={"totp_code": code})

    # Ver /auth/mfa/setup y comprobar QR
    resp_setup = client.get("/auth/mfa/setup")
    assert resp_setup.status_code == 200
    assert "data:image/png;base64," in resp_setup.get_data(as_text=True)

    # Crear usuario vía /admin/users y comprobar que muestra su QR de enrolamiento inmediato
    resp_admin = client.post(
        "/admin/users",
        data={
            "username": "analista_ti",
            "password": "OtraClave123!",
            "role": "gerente",
            "department": "TI",
        },
        follow_redirects=True,
    )
    assert resp_admin.status_code == 200
    admin_html = resp_admin.get_data(as_text=True)
    assert "analista_ti" in admin_html
    assert "Enrolamiento MFA inicial" in admin_html
    assert "data:image/png;base64," in admin_html

    # Logout limpia la sesión
    resp_logout = client.get("/auth/logout", follow_redirects=False)
    assert resp_logout.status_code == 302
    with client.session_transaction() as sess:
        assert "user_id" not in sess

    # Con DEV_FAKE_USER activo current_user() sigue funcionando para los demás módulos
    monkeypatch.setenv("DEV_FAKE_USER", "gerente")
    with app.app_context():
        cu = current_user()
        assert cu is not None
        assert cu["username"] == "gerente"


def test_totp_anti_replay_rechaza_codigo_reutilizado(app, client, monkeypatch):
    """Verifica que un mismo código TOTP no pueda reutilizarse dos veces."""
    monkeypatch.delenv("DEV_FAKE_USER", raising=False)

    with app.app_context():
        admin_row = get_user_by_username("admin")
        assert admin_row is not None
        code = pyotp.TOTP(admin_row["totp_secret"]).now()

    # Primer uso: válido
    client.post("/auth/login", data={"username": "admin", "password": DEV_PASSWORD})
    resp1 = client.post("/auth/mfa", data={"totp_code": code}, follow_redirects=False)
    assert resp1.status_code == 302

    # Cerrar sesión e intentar reutilizar el mismo código dentro de la ventana
    client.get("/auth/logout")
    client.post("/auth/login", data={"username": "admin", "password": DEV_PASSWORD})
    resp2 = client.post("/auth/mfa", data={"totp_code": code}, follow_redirects=False)
    assert resp2.status_code == 401
    assert "Código TOTP inválido" in resp2.get_data(as_text=True)
