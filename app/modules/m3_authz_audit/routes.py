"""Rutas del Módulo 3 (Autorización y auditoría - Erickoso).

Prefijo reservado:
- /admin/audit
"""

from __future__ import annotations

from flask import abort, render_template, request

from app.db import get_db
from app.modules.m1_auth.service import current_user
from app.modules.m3_authz_audit import bp
from app.modules.m3_authz_audit.service import authorize
from app.shared.constants import RESULTS

_PAGE_SIZE = 50


def _parse_page(raw: str | None) -> int:
    try:
        page = int(raw or "1")
    except (TypeError, ValueError):
        return 1
    return page if page >= 1 else 1


@bp.route("/admin/audit")
def audit_view():
    user = current_user()
    if not authorize(user, "view_audit", resource="audit"):
        abort(403)

    username = (request.args.get("username") or "").strip()
    action = (request.args.get("action") or "").strip()
    result = (request.args.get("result") or "").strip().upper()

    # Validación estricta del filtro de resultado (evita valores arbitrarios).
    if result and result not in RESULTS:
        abort(400)

    page = _parse_page(request.args.get("page"))

    where: list[str] = []
    params: list[str] = []
    if username:
        where.append("username = ?")
        params.append(username)
    if action:
        where.append("action = ?")
        params.append(action)
    if result:
        where.append("result = ?")
        params.append(result)

    clause = (" WHERE " + " AND ".join(where)) if where else ""
    db = get_db()

    total = int(
        db.execute(
            f"SELECT COUNT(*) AS total FROM audit_log{clause}", params
        ).fetchone()["total"]
    )
    total_pages = max(1, (total + _PAGE_SIZE - 1) // _PAGE_SIZE)
    if page > total_pages:
        page = total_pages
    offset = (page - 1) * _PAGE_SIZE

    rows = db.execute(
        "SELECT id, timestamp, username, action, resource, result, detail "
        f"FROM audit_log{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
        [*params, _PAGE_SIZE, offset],
    ).fetchall()
    events = [dict(row) for row in rows]

    return render_template(
        "m3_authz_audit/audit.html",
        title="Registro de auditoría",
        events=events,
        filters={"username": username, "action": action, "result": result},
        page=page,
        total=total,
        total_pages=total_pages,
        page_size=_PAGE_SIZE,
    )
