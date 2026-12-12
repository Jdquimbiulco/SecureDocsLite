"""Rutas stub del Módulo 4 (Firma RSA, HTTPS y Wireshark - JaGuaquin).

Prefijos reservados:
- /signatures/<int:doc_id>/sign
- /signatures/<int:doc_id>/verify
"""

from __future__ import annotations

from flask import abort, render_template

from app.modules.m1_auth.service import current_user
from app.modules.m3_authz_audit.service import authorize
from app.modules.m4_signing_tls import bp
from app.shared.repo import get_document


@bp.route("/signatures/<int:doc_id>/sign", methods=["GET", "POST"])
def sign_doc(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if not authorize(user, "sign", resource=f"document:{doc_id}"):
        abort(403)
    return render_template(
        "m4_signing_tls/stub.html",
        title=f"Firmar documento #{doc_id}",
        endpoint=f"/signatures/{doc_id}/sign",
        owner="JaGuaquin",
        description="Firma digital RSA-3072 sobre el SHA-256 registrado en la tabla documents.",
        doc=doc,
    )


@bp.route("/signatures/<int:doc_id>/verify", methods=["GET", "POST"])
def verify_doc(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if not authorize(user, "verify_signature", resource=f"document:{doc_id}"):
        abort(403)
    return render_template(
        "m4_signing_tls/stub.html",
        title=f"Verificar firma del documento #{doc_id}",
        endpoint=f"/signatures/{doc_id}/verify",
        owner="JaGuaquin",
        description="Cálculo del SHA-256 de un archivo subido y verificación de la firma RSA almacenada.",
        doc=doc,
    )
