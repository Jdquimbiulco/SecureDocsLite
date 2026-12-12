"""Rutas stub del Módulo 2 (Documentos y cifrado - Jerson).

Prefijos reservados:
- /documents/
- /documents/upload
- /documents/<int:doc_id>
- /documents/<int:doc_id>/download
- /documents/<int:doc_id>/verify-integrity
"""

from __future__ import annotations

from flask import abort, render_template

from app.modules.m1_auth.service import current_user
from app.modules.m2_documents import bp
from app.modules.m3_authz_audit.service import authorize
from app.shared.repo import get_document, list_documents


@bp.route("/documents/")
def list_docs():
    user = current_user()
    if not authorize(user, "read", resource="documents"):
        abort(403)
    docs = list_documents()
    return render_template(
        "m2_documents/stub.html",
        title="Documentos",
        endpoint="/documents/",
        owner="Jerson",
        description="Listado de documentos registrados en la base de datos (datos ficticios del seed por ahora).",
        docs=docs,
    )


@bp.route("/documents/upload", methods=["GET", "POST"])
def upload_doc():
    user = current_user()
    if not authorize(user, "upload", resource="documents"):
        abort(403)
    return render_template(
        "m2_documents/stub.html",
        title="Subir documento",
        endpoint="/documents/upload",
        owner="Jerson",
        description="Subida de archivo, cálculo de SHA-256, cifrado AES-256-GCM y registro de metadatos.",
    )


@bp.route("/documents/<int:doc_id>")
def view_doc(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if not authorize(user, "read", resource=f"document:{doc_id}"):
        abort(403)
    return render_template(
        "m2_documents/stub.html",
        title=f"Detalle del documento #{doc_id}",
        endpoint=f"/documents/{doc_id}",
        owner="Jerson",
        description="Metadatos del documento y enlaces a descarga, verificación de integridad y firma RSA.",
        doc=doc,
    )


@bp.route("/documents/<int:doc_id>/download")
def download_doc(doc_id: int):
    user = current_user()
    if not authorize(user, "download", resource=f"document:{doc_id}"):
        abort(403)
    return render_template(
        "m2_documents/stub.html",
        title=f"Descargar documento #{doc_id}",
        endpoint=f"/documents/{doc_id}/download",
        owner="Jerson",
        description="Descifrado AES-256-GCM en memoria y envío seguro del archivo con verificación de integridad.",
    )


@bp.route("/documents/<int:doc_id>/verify-integrity", methods=["GET", "POST"])
def verify_integrity(doc_id: int):
    user = current_user()
    if not authorize(user, "verify_integrity", resource=f"document:{doc_id}"):
        abort(403)
    return render_template(
        "m2_documents/stub.html",
        title=f"Verificar integridad #{doc_id}",
        endpoint=f"/documents/{doc_id}/verify-integrity",
        owner="Jerson",
        description="Recálculo de SHA-256 y validación de etiqueta GCM para detectar manipulación.",
    )
