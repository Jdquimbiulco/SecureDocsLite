"""Rutas stub del Módulo 3 (Autorización y auditoría - Erickoso).

Prefijos reservados:
- /admin/audit
"""

from __future__ import annotations

from flask import abort, render_template

from app.db import get_db
from app.modules.m1_auth.service import current_user
from app.modules.m3_authz_audit import bp
from app.modules.m3_authz_audit.service import authorize


@bp.route("/admin/audit")
def audit_view():
    user = current_user()
    if not authorize(user, "view_audit", resource="audit"):
        abort(403)
    db = get_db()
    rows = db.execute(
        "SELECT id, timestamp, username, action, resource, result, detail "
        "FROM audit_log ORDER BY id DESC LIMIT 50"
    ).fetchall()
    events = [dict(row) for row in rows]
    return render_template(
        "m3_authz_audit/stub.html",
        title="Registro de auditoría",
        endpoint="/admin/audit",
        owner="Erickoso",
        description="Últimos eventos registrados en audit_log (audit.log() ya es funcional).",
        events=events,
    )
