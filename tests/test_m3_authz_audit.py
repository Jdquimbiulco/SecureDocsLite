"""Pruebas del Módulo 3: Autorización y auditoría (Erickoso).

Casos formales: P08, P09, P11. Se usa la BD SQLite real del fixture; solo se
monkeypatchean fallos internos de BD/auditoría y metadatos corruptos.
"""

from __future__ import annotations

import os
import re
import sqlite3
from contextlib import contextmanager

import pytest

from app.db import get_db
from app.modules.m3_authz_audit import audit
from app.modules.m3_authz_audit import service as m3_service
from app.modules.m3_authz_audit.service import authorize
from app.shared.repo import get_user_by_username

UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
UTC_BODY_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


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


def _public_user(app, username: str) -> dict:
    with app.app_context():
        row = get_user_by_username(username)
        assert row is not None
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "department": row["department"],
        }


def _doc_id(app, filename: str) -> int:
    with app.app_context():
        rows = get_db().execute(
            "SELECT id FROM documents WHERE original_filename = ?", (filename,)
        ).fetchall()
        assert len(rows) == 1
        return int(rows[0]["id"])


def _insert_user(app, username: str, role: str, department: str) -> int:
    with app.app_context():
        db = get_db()
        cur = db.execute(
            "INSERT INTO users (username, password_hash, role, department, totp_secret) "
            "VALUES (?, ?, ?, ?, ?)",
            (username, "synthetic-hash", role, department, "synthetic-totp"),
        )
        db.commit()
        return int(cur.lastrowid)


def _insert_doc(
    app,
    owner_id: int,
    department: str,
    classification: str,
    filename: str,
    assigned_manager_id: int | None = None,
) -> int:
    with app.app_context():
        db = get_db()
        cur = db.execute(
            "INSERT INTO documents "
            "(owner_id, assigned_manager_id, department, classification, "
            "original_filename, stored_filename, nonce, sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                owner_id,
                assigned_manager_id,
                department,
                classification,
                filename,
                f"stored_{filename}",
                "0" * 24,
                "f" * 64,
            ),
        )
        db.commit()
        return int(cur.lastrowid)


def _grant(app, document_id: int, user_id: int) -> None:
    with app.app_context():
        db = get_db()
        db.execute(
            "INSERT OR IGNORE INTO document_access (document_id, user_id) VALUES (?, ?)",
            (document_id, user_id),
        )
        db.commit()


def _revoke(app, document_id: int, user_id: int) -> None:
    with app.app_context():
        db = get_db()
        db.execute(
            "DELETE FROM document_access WHERE document_id = ? AND user_id = ?",
            (document_id, user_id),
        )
        db.commit()


def _auth(app, user, action, resource=None) -> bool:
    with app.app_context():
        return authorize(user, action, resource)


def _audit_rows(app) -> list[dict]:
    with app.app_context():
        return [
            dict(r)
            for r in get_db()
            .execute("SELECT * FROM audit_log ORDER BY id ASC")
            .fetchall()
        ]


def _insert_audit(app, username, action, resource, result, detail) -> int:
    with app.app_context():
        return audit.log(
            action=action,
            resource=resource,
            result=result,
            detail=detail,
            username=username,
        )


def _clear_audit(app) -> None:
    with app.app_context():
        db = get_db()
        db.execute("DELETE FROM audit_log")
        db.commit()


# ---------------------------------------------------------------------------
# P08 / P09 / P11
# ---------------------------------------------------------------------------


@pytest.mark.caso(id="P08", objetivo="Denegación RBAC/ABAC a documento ajeno y firma no asignada")
def test_p08_denegacion_por_defecto_y_ajeno(app, client):
    """Contrato: nulo/desconocido denegado; empleado cruza depto 403; admin documento ajeno 403."""
    doc_ti = _doc_id(app, "arquitectura_red_demo.txt")

    assert _auth(app, None, "read", f"document:{doc_ti}") is False
    assert _auth(app, {"id": 1, "username": "x", "role": "superadmin", "department": "TI"}, "read", f"document:{doc_ti}") is False
    assert _auth(app, _public_user(app, "empleado1"), "read", f"document:{doc_ti}") is False
    assert _auth(app, _public_user(app, "admin"), "read", f"document:{doc_ti}") is False

    with login_as(client, "empleado1"):
        assert client.get(f"/documents/{doc_ti}").status_code == 403
    with login_as(client, "admin"):
        assert client.get(f"/documents/{doc_ti}").status_code == 403

    results = [r["result"] for r in _audit_rows(app)]
    assert "DENIED" in results


@pytest.mark.caso(id="P09", objetivo="Acceso permitido mediante regla ABAC explícita (document_access)")
def test_p09_acceso_explicito_y_revocacion(app, client):
    """Acceso explícito permite cruzar departamento; al revocarlo vuelve a 403."""
    doc_finanzas = _doc_id(app, "presupuesto_2026_demo.pdf")
    empleado2 = _public_user(app, "empleado2")

    assert _auth(app, empleado2, "read", f"document:{doc_finanzas}") is True
    with login_as(client, "empleado2"):
        assert client.get(f"/documents/{doc_finanzas}").status_code == 200

    _revoke(app, doc_finanzas, empleado2["id"])
    assert _auth(app, empleado2, "read", f"document:{doc_finanzas}") is False
    with login_as(client, "empleado2"):
        assert client.get(f"/documents/{doc_finanzas}").status_code == 403

    events = _audit_rows(app)
    assert any(e["result"] == "ALLOWED" for e in events)
    assert any(e["result"] == "DENIED" for e in events)


def test_listado_documental_filtrado_por_autorizacion(app, client):
    """La colección /documents/ solo muestra metadatos autorizados (M2 + M3)."""
    with login_as(client, "empleado1"):
        body = client.get("/documents/").get_data(as_text=True)
    assert "presupuesto_2026_demo.pdf" in body
    assert "arquitectura_red_demo.txt" not in body
    assert "politica_uso_publica.pdf" not in body

    with login_as(client, "empleado2"):
        body = client.get("/documents/").get_data(as_text=True)
    assert "arquitectura_red_demo.txt" in body
    # Acceso explícito de document_access permite ver el documento de Finanzas.
    assert "presupuesto_2026_demo.pdf" in body
    assert "politica_uso_publica.pdf" not in body

    with login_as(client, "admin"):
        body = client.get("/documents/").get_data(as_text=True)
    assert "politica_uso_publica.pdf" in body
    assert "presupuesto_2026_demo.pdf" not in body
    assert "arquitectura_red_demo.txt" not in body


@pytest.mark.caso(id="P11", objetivo="Registro y visualización de eventos en audit_log (solo admin)")
def test_p11_auditoria_solo_admin_y_eventos_persistidos(app, client):
    """Empleado 403; admin 200 con eventos UTC; auditoría persistida."""
    _clear_audit(app)
    _insert_audit(app, "empleado1", "login", "auth", "ALLOWED", "login de prueba")
    _insert_audit(app, "empleado1", "read", "document:2", "DENIED", "acceso denegado de prueba")

    with login_as(client, "empleado1"):
        assert client.get("/admin/audit").status_code == 403
    with login_as(client, "admin"):
        response = client.get("/admin/audit")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "login de prueba" in body
    assert "acceso denegado de prueba" in body
    assert UTC_BODY_RE.search(body) is not None

    rows = _audit_rows(app)
    assert any(r["action"] == "view_audit" and r["result"] == "DENIED" for r in rows)
    assert any(r["action"] == "view_audit" and r["result"] == "ALLOWED" for r in rows)


# ---------------------------------------------------------------------------
# Matriz RBAC / acciones
# ---------------------------------------------------------------------------


def test_rbac_acciones_administrativas_y_upload(app):
    admin = _public_user(app, "admin")
    gerente = _public_user(app, "gerente")
    empleado = _public_user(app, "empleado1")

    assert _auth(app, admin, "manage_users", "users") is True
    assert _auth(app, admin, "view_audit", "audit") is True
    assert _auth(app, admin, "manage_users", "documents") is False
    assert _auth(app, admin, "view_audit", "users") is False
    assert _auth(app, gerente, "manage_users", "users") is False
    assert _auth(app, gerente, "view_audit", "audit") is False
    assert _auth(app, empleado, "manage_users", "users") is False
    assert _auth(app, empleado, "view_audit", "audit") is False

    # Upload: solo empleado con resource documents o None.
    assert _auth(app, empleado, "upload", "documents") is True
    assert _auth(app, empleado, "upload", None) is True
    assert _auth(app, gerente, "upload", "documents") is False
    assert _auth(app, admin, "upload", None) is False
    assert _auth(app, empleado, "upload", "document:1") is False

    assert _auth(app, admin, "delete", None) is False
    assert _auth(app, {"id": 1, "username": "admin", "role": "root", "department": "Administración"}, "read", "document:3") is False


def test_matriz_lectura_documental(app):
    admin = _public_user(app, "admin")
    gerente = _public_user(app, "gerente")
    empleado1 = _public_user(app, "empleado1")
    empleado2 = _public_user(app, "empleado2")

    doc_finanzas = _doc_id(app, "presupuesto_2026_demo.pdf")  # confidencial Finanzas
    doc_ti = _doc_id(app, "arquitectura_red_demo.txt")          # interno TI
    doc_admin = _doc_id(app, "politica_uso_publica.pdf")        # publico Administración

    # Propietario y asignaciones semilla.
    assert _auth(app, empleado1, "read", f"document:{doc_finanzas}") is True
    assert _auth(app, empleado2, "read", f"document:{doc_ti}") is True
    assert _auth(app, gerente, "read", f"document:{doc_finanzas}") is True
    assert _auth(app, admin, "read", f"document:{doc_admin}") is True

    # Frontera departamental: ni propiedad ni público la evaden.
    assert _auth(app, empleado1, "read", f"document:{doc_ti}") is False
    assert _auth(app, empleado1, "read", f"document:{doc_admin}") is False
    assert _auth(app, gerente, "read", f"document:{doc_ti}") is False
    assert _auth(app, admin, "read", f"document:{doc_finanzas}") is False

    # Público/interno del mismo departamento sí; confidencial ajeno no.
    publico_fin = _insert_doc(app, admin["id"], "Finanzas", "publico", "publico_fin.txt")
    interno_fin = _insert_doc(app, admin["id"], "Finanzas", "interno", "interno_fin.txt")
    confidencial_fin = _insert_doc(app, admin["id"], "Finanzas", "confidencial", "confidencial_fin.txt")
    assert _auth(app, empleado1, "read", f"document:{publico_fin}") is True
    assert _auth(app, empleado1, "read", f"document:{interno_fin}") is True
    assert _auth(app, empleado1, "read", f"document:{confidencial_fin}") is False
    assert _auth(app, gerente, "read", f"document:{interno_fin}") is True
    assert _auth(app, gerente, "read", f"document:{confidencial_fin}") is False

    # Propiedad fuera del departamento sigue denegada sin acceso explícito.
    ajeno_propio = _insert_doc(app, empleado1["id"], "TI", "publico", "propio_ti.txt")
    assert _auth(app, empleado1, "read", f"document:{ajeno_propio}") is False

    # Acceso explícito para admin (no hay bypass global).
    _grant(app, doc_finanzas, admin["id"])
    assert _auth(app, admin, "read", f"document:{doc_finanzas}") is True

    # Verificaciones de integridad/firma usan las mismas reglas de lectura.
    assert _auth(app, empleado2, "verify_integrity", f"document:{doc_finanzas}") is True
    assert _auth(app, empleado1, "verify_signature", f"document:{doc_ti}") is False


def test_firma_solo_gerente_asignado(app, client):
    admin = _public_user(app, "admin")
    gerente = _public_user(app, "gerente")
    empleado1 = _public_user(app, "empleado1")
    empleado2 = _public_user(app, "empleado2")

    doc_finanzas = _doc_id(app, "presupuesto_2026_demo.pdf")
    doc_admin = _doc_id(app, "politica_uso_publica.pdf")

    assert _auth(app, gerente, "sign", f"document:{doc_finanzas}") is True
    assert _auth(app, gerente, "sign", f"document:{doc_admin}") is False
    assert _auth(app, admin, "sign", f"document:{doc_finanzas}") is False
    assert _auth(app, empleado1, "sign", f"document:{doc_finanzas}") is False
    # El grant de lectura no concede firma.
    assert _auth(app, empleado2, "sign", f"document:{doc_finanzas}") is False

    # La asignación de gerente sí cruza departamento (excepción explícita).
    asignado_ti = _insert_doc(
        app, empleado2["id"], "TI", "confidencial", "asignado_ti.txt", gerente["id"]
    )
    assert _auth(app, gerente, "sign", f"document:{asignado_ti}") is True
    assert _auth(app, gerente, "read", f"document:{asignado_ti}") is True

    # Rutas: empleado/admin no firman; gerente asignado sí.
    with login_as(client, "empleado1"):
        assert client.get(f"/signatures/{doc_finanzas}/sign").status_code == 403
    with login_as(client, "admin"):
        assert client.get(f"/signatures/{doc_finanzas}/sign").status_code == 403
    with login_as(client, "gerente"):
        assert client.get(f"/signatures/{doc_finanzas}/sign").status_code == 200


# ---------------------------------------------------------------------------
# Entradas inválidas, metadatos falsificados y fallos seguros
# ---------------------------------------------------------------------------


def test_entradas_y_etiquetas_invalidas_denegadas(app):
    admin = _public_user(app, "admin")
    doc_admin = _doc_id(app, "politica_uso_publica.pdf")

    invalid_users = [
        None,
        {},
        {"id": 1},
        {"id": True, "username": "admin", "role": "admin", "department": "Administración"},
        {"id": "1", "username": "admin", "role": "admin", "department": "Administración"},
        {"id": 1, "username": "", "role": "admin", "department": "Administración"},
        {"id": 1, "username": "admin", "role": "admin", "department": ""},
        {"id": 1, "username": "admin", "role": "desconocido", "department": "Administración"},
    ]
    for user in invalid_users:
        assert _auth(app, user, "read", f"document:{doc_admin}") is False

    invalid_resources = [
        None,
        "documents",
        "users",
        "audit",
        "document:0",
        "document:-1",
        "document:+1",
        "document:01",
        "document: 1",
        "document:1abc",
        "document:",
        "documents:1",
        {},
        {"id": "1"},
        {"id": True},
        {"id": 0},
        {"id": -1},
        "document:999999",
    ]
    for resource in invalid_resources:
        assert _auth(app, admin, "read", resource) is False

    assert _auth(app, admin, "accion_desconocida", None) is False


def test_metadatos_dict_no_son_confiables(app):
    empleado1 = _public_user(app, "empleado1")
    doc_ti = _doc_id(app, "arquitectura_red_demo.txt")

    # Elevación de rol manipulando el dict: debe cotejarse con la BD.
    forged = dict(empleado1)
    forged["role"] = "admin"
    assert _auth(app, forged, "read", f"document:{doc_ti}") is False

    # Suplantación de username.
    forged = dict(empleado1)
    forged["username"] = "admin"
    assert _auth(app, forged, "read", f"document:{doc_ti}") is False

    # Metadatos del recurso falsificados: se recarga el documento canónico.
    fake_resource = {
        "id": doc_ti,
        "owner_id": empleado1["id"],
        "department": "Finanzas",
        "classification": "publico",
    }
    assert _auth(app, empleado1, "read", fake_resource) is False


def test_clasificacion_desconocida_y_metadatos_corruptos(app, monkeypatch):
    empleado2 = _public_user(app, "empleado2")
    doc_finanzas = _doc_id(app, "presupuesto_2026_demo.pdf")

    def fake_doc(**overrides):
        base = {
            "id": doc_finanzas,
            "owner_id": 3,
            "assigned_manager_id": 2,
            "department": "Finanzas",
            "classification": "confidencial",
        }
        base.update(overrides)
        return base

    monkeypatch.setattr(m3_service, "get_document", lambda _id: fake_doc(classification="secreto"))
    assert _auth(app, empleado2, "read", f"document:{doc_finanzas}") is False

    monkeypatch.setattr(m3_service, "get_document", lambda _id: fake_doc(department=""))
    assert _auth(app, empleado2, "read", f"document:{doc_finanzas}") is False

    monkeypatch.setattr(m3_service, "get_document", lambda _id: fake_doc(owner_id=0))
    assert _auth(app, empleado2, "read", f"document:{doc_finanzas}") is False


def test_fallos_de_lookup_deniegan_y_registran_failed(app, monkeypatch):
    admin = _public_user(app, "admin")
    doc_admin = _doc_id(app, "politica_uso_publica.pdf")

    def boom(*args, **kwargs):
        raise sqlite3.OperationalError("fallo simulado de BD")

    monkeypatch.setattr(m3_service, "get_user", boom)
    assert _auth(app, admin, "read", f"document:{doc_admin}") is False
    monkeypatch.undo()

    monkeypatch.setattr(m3_service, "get_document", boom)
    assert _auth(app, admin, "read", f"document:{doc_admin}") is False
    monkeypatch.undo()

    monkeypatch.setattr(m3_service, "has_explicit_access", boom)
    assert _auth(app, admin, "read", f"document:{doc_admin}") is False

    failed = [r for r in _audit_rows(app) if r["result"] == "FAILED"]
    assert len(failed) >= 3
    for row in failed:
        assert "SELECT" not in row["detail"].upper()
        assert "fallo simulado" not in row["detail"]


def test_fallo_de_auditoria_no_concede_permiso(app, monkeypatch, caplog):
    admin = _public_user(app, "admin")
    doc_admin = _doc_id(app, "politica_uso_publica.pdf")

    def audit_boom(**kwargs):
        raise RuntimeError("auditoría caída")

    monkeypatch.setattr(m3_service.audit, "log", audit_boom)
    with caplog.at_level("WARNING"):
        assert _auth(app, admin, "read", f"document:{doc_admin}") is False
    assert any("auditoría" in record.message.lower() for record in caplog.records)


# ---------------------------------------------------------------------------
# audit.log y vista admin (filtros, paginación, escaping)
# ---------------------------------------------------------------------------


def test_audit_log_contrato_y_timestamp_utc(app):
    with app.app_context():
        event_id = audit.log("login", "auth", "ALLOWED", "evento auth", username="admin")
    assert isinstance(event_id, int) and event_id > 0

    with app.app_context():
        row = dict(get_db().execute("SELECT * FROM audit_log WHERE id = ?", (event_id,)).fetchone())
    assert row["action"] == "login"
    assert row["result"] == "ALLOWED"
    assert UTC_RE.match(row["timestamp"]) is not None

    with pytest.raises(ValueError):
        with app.app_context():
            audit.log("login", "auth", "INVALIDO")


def test_vista_auditoria_filtros_validacion_e_injection(app, client):
    _clear_audit(app)
    _insert_audit(app, "empleado1", "login", "auth", "ALLOWED", "FILTER-TARGET")
    _insert_audit(app, "admin", "read", "document:2", "DENIED", "FILTER-OTHER")

    with login_as(client, "admin"):
        assert client.get("/admin/audit?username=empleado1").status_code == 200
        body = client.get("/admin/audit?username=empleado1").get_data(as_text=True)
        assert "FILTER-TARGET" in body
        assert "FILTER-OTHER" not in body

        body = client.get("/admin/audit?action=login").get_data(as_text=True)
        assert "FILTER-TARGET" in body
        assert "FILTER-OTHER" not in body

        body = client.get("/admin/audit?result=DENIED").get_data(as_text=True)
        assert "FILTER-OTHER" in body
        assert "FILTER-TARGET" not in body

        assert client.get("/admin/audit?result=BOGUS").status_code == 400

        body = client.get("/admin/audit?username=admin'%20OR%201=1%20--").get_data(as_text=True)
        assert "FILTER-TARGET" not in body
        assert "FILTER-OTHER" not in body
        assert "OR 1=1" not in body or "value=" in body  # solo podría aparecer en el input

        body = client.get("/admin/audit?username=no-existe").get_data(as_text=True)
        assert "No hay eventos de auditoría" in body


def test_vista_auditoria_paginacion_y_escaping_html(app, client):
    _clear_audit(app)
    for i in range(60):
        _insert_audit(app, "empleado1", "read", f"document:{i + 1}", "ALLOWED", f"PAGE-MARK-{i:02d}")
    _insert_audit(app, "empleado1", "read", "document:999", "DENIED", "<script>alert(1)</script>")

    with login_as(client, "admin"):
        page1 = client.get("/admin/audit?page=1").get_data(as_text=True)
        page2 = client.get("/admin/audit?page=2").get_data(as_text=True)

    assert "PAGE-MARK-00" not in page1
    assert "PAGE-MARK-00" in page2
    assert "PAGE-MARK-59" in page1
    assert "<script>alert(1)</script>" not in page1
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page1


def test_identificadores_fuera_de_rango_se_deniegan(app):
    admin = _public_user(app, "admin")
    for resource in ({"id": 2**63}, "document:" + str(2**63), "document:" + "9" * 5000):
        assert _auth(app, admin, "read", resource) is False
    assert _auth(app, dict(admin, id=2**63), "view_audit", "audit") is False


def test_propiedad_admin_gerente_no_depende_departamento(app):
    for username in ("admin", "gerente"):
        user = _public_user(app, username)
        doc = _insert_doc(app, user["id"], "TI", "confidencial", username + "_propio.txt")
        assert _auth(app, user, "read", {"id": doc}) is True


def test_p08_p09_p11_sesion_real_mfa(app, client, monkeypatch):
    """Autorización HTTP tras contraseña y TOTP reales, sin DEV_FAKE_USER."""
    import pyotp
    from scripts.seed import DEV_PASSWORD

    monkeypatch.delenv("DEV_FAKE_USER", raising=False)

    def authenticate(username):
        with client.session_transaction() as session:
            session.clear()
        response = client.post("/auth/login", data={"username": username, "password": DEV_PASSWORD})
        assert response.status_code == 302
        with app.app_context():
            user = get_user_by_username(username)
            code = pyotp.TOTP(user["totp_secret"]).now()
        assert client.post("/auth/mfa", data={"totp_code": code}).status_code == 302
        return user

    finance = _doc_id(app, "presupuesto_2026_demo.pdf")
    employee = authenticate("empleado2")
    _revoke(app, finance, employee["id"])
    assert client.get(f"/documents/{finance}").status_code == 403
    _grant(app, finance, employee["id"])
    assert client.get(f"/documents/{finance}").status_code == 200
    _revoke(app, finance, employee["id"])
    assert client.get(f"/documents/{finance}").status_code == 403
    assert client.get(f"/signatures/{finance}/sign").status_code == 403
    assert client.get("/admin/audit").status_code == 403
    authenticate("admin")
    assert client.get(f"/documents/{finance}").status_code == 403
    response = client.get("/admin/audit")
    assert response.status_code == 200
    assert b"ALLOWED" in response.data and b"DENIED" in response.data
    rows = _audit_rows(app)
    relevant = [row for row in rows if row["username"] == "empleado2" and row["resource"] == f"document:{finance}"]
    assert {"ALLOWED", "DENIED"} <= {row["result"] for row in relevant}
    assert all(UTC_RE.fullmatch(row["timestamp"]) for row in relevant)
