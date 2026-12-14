"""Rutas del Módulo 1: Usuarios y autenticación (Juan).

Prefijos reservados:
- /auth/login
- /auth/mfa
- /auth/logout
- /auth/mfa/setup
- /admin/users
"""

from __future__ import annotations

import pyotp
from flask import abort, flash, redirect, render_template, request, session, url_for

from app.db import get_db
from app.modules.m1_auth import bp
from app.modules.m1_auth.service import (
    create_user,
    current_user,
    generate_qr_data_uri,
    get_totp_provisioning_uri,
    list_users,
    login_required,
    verify_credentials,
    verify_totp_code,
)
from app.modules.m3_authz_audit import audit
from app.modules.m3_authz_audit.service import authorize
from app.shared.constants import ROLES
from app.shared.repo import get_user


@bp.route("/auth/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = verify_credentials(username, password)
        if user is None:
            audit.log(
                action="login",
                resource="auth",
                result="FAILED",
                detail="Credenciales inválidas",
                username=username or None,
            )
            flash("Usuario o contraseña incorrectos.", "error")
            return render_template("m1_auth/login.html"), 401

        # Paso 1 completado: aún NO se establece session["user_id"] hasta verificar TOTP.
        session.clear()
        session["pending_user_id"] = int(user["id"])
        return redirect(url_for("m1_auth.mfa"))

    return render_template("m1_auth/login.html")


@bp.route("/auth/mfa", methods=["GET", "POST"])
def mfa():
    pending_user_id = session.get("pending_user_id")
    if pending_user_id is None:
        flash("Debes iniciar sesión primero.", "warning")
        return redirect(url_for("m1_auth.login"))

    user = get_user(int(pending_user_id))
    if user is None:
        session.clear()
        flash("Sesión de verificación inválida. Inicia sesión de nuevo.", "error")
        return redirect(url_for("m1_auth.login"))

    if request.method == "POST":
        code = request.form.get("totp_code", "")
        if not verify_totp_code(user["totp_secret"], code, user_id=int(user["id"])):
            audit.log(
                action="mfa_verify",
                resource="auth",
                result="FAILED",
                detail="Código TOTP inválido",
                username=user["username"],
            )
            flash("Código TOTP inválido o expirado.", "error")
            return render_template("m1_auth/mfa.html", username=user["username"]), 401

        # Mitigación de fijación de sesión: limpiar y asignar la sesión definitiva.
        session.clear()
        session["user_id"] = int(user["id"])
        audit.log(
            action="login",
            resource="auth",
            result="ALLOWED",
            detail="Inicio de sesión con Argon2 + TOTP completado",
            username=user["username"],
        )
        flash(f"Bienvenido, {user['username']}.", "success")
        return redirect(url_for("m2_documents.list_docs"))

    return render_template("m1_auth/mfa.html", username=user["username"])


@bp.route("/auth/logout", methods=["GET", "POST"])
def logout():
    user = current_user()
    session.clear()
    if user is not None:
        audit.log(
            action="logout",
            resource="auth",
            result="ALLOWED",
            detail="Cierre de sesión",
            username=user["username"],
        )
    flash("Sesión cerrada correctamente.", "info")
    return redirect(url_for("m1_auth.login"))


@bp.route("/auth/mfa/setup", methods=["GET", "POST"])
@login_required
def mfa_setup():
    user_summary = current_user()
    if user_summary is None:
        return redirect(url_for("m1_auth.login"))

    user = get_user(int(user_summary["id"]))
    if user is None:
        session.clear()
        return redirect(url_for("m1_auth.login"))

    if request.method == "POST":
        new_secret = pyotp.random_base32()
        db = get_db()
        db.execute(
            "UPDATE users SET totp_secret = ? WHERE id = ?",
            (new_secret, user["id"]),
        )
        db.commit()
        user["totp_secret"] = new_secret
        audit.log(
            action="mfa_setup",
            resource=f"user:{user['id']}",
            result="ALLOWED",
            detail="Secreto TOTP regenerado",
            username=user["username"],
        )
        flash("Se generó un nuevo secreto TOTP. Escanea el nuevo código QR.", "success")

    uri = get_totp_provisioning_uri(user["username"], user["totp_secret"])
    qr_data_uri = generate_qr_data_uri(uri)
    return render_template(
        "m1_auth/mfa_setup.html",
        user=user_summary,
        qr_data_uri=qr_data_uri,
        totp_secret=user["totp_secret"],
        provisioning_uri=uri,
    )


@bp.route("/admin/users", methods=["GET", "POST"])
@login_required
def admin_users():
    user = current_user()
    if not authorize(user, "manage_users", resource="users"):
        abort(403)

    enrolled_user = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "").strip()
        department = request.form.get("department", "").strip()

        try:
            new_id = create_user(username, password, role, department)
        except ValueError as exc:
            audit.log(
                action="manage_users",
                resource="users",
                result="FAILED",
                detail=f"Alta de usuario rechazada: {exc}",
                username=user["username"] if user else None,
            )
            flash(str(exc), "error")
        else:
            audit.log(
                action="manage_users",
                resource=f"user:{new_id}",
                result="ALLOWED",
                detail=f"Usuario creado: {username} (rol={role}, depto={department})",
                username=user["username"] if user else None,
            )
            created_row = get_user(new_id)
            if created_row is not None:
                uri = get_totp_provisioning_uri(
                    created_row["username"], created_row["totp_secret"]
                )
                enrolled_user = {
                    "id": new_id,
                    "username": created_row["username"],
                    "role": created_row["role"],
                    "department": created_row["department"],
                    "totp_secret": created_row["totp_secret"],
                    "qr_data_uri": generate_qr_data_uri(uri),
                }
            flash(
                f"Usuario '{username}' creado correctamente (ID {new_id}). "
                "Escanea el código QR mostrado abajo para registrar su app autenticadora.",
                "success",
            )

    users = list_users()
    return render_template(
        "m1_auth/admin_users.html",
        users=users,
        roles=ROLES,
        enrolled_user=enrolled_user,
    )
