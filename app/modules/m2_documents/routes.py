"""Rutas del Módulo 2 (Documentos y cifrado - Jerson).

Prefijos reservados:
- /documents/                          listado
- /documents/upload                    subida cifrada (GET formulario, POST procesa)
- /documents/<int:doc_id>              detalle
- /documents/<int:doc_id>/download     descarga descifrada con verificación
- /documents/<int:doc_id>/verify-integrity  verificación de integridad
"""

from __future__ import annotations

from io import BytesIO

from flask import abort, flash, redirect, render_template, request, send_file, url_for

from app.modules.m1_auth.service import current_user
from app.modules.m2_documents import bp
from app.modules.m2_documents.service import (
    DocumentIntegrityError,
    load_plaintext,
    save_uploaded_document,
    storage_exists,
    verify_document,
)
from app.modules.m3_authz_audit import audit
from app.modules.m3_authz_audit.service import authorize
from app.shared.constants import CLASSIFICATIONS
from app.shared.repo import get_document, list_documents


def _username(user) -> str | None:
    return user.get("username") if isinstance(user, dict) else None


@bp.route("/documents/")
def list_docs():
    user = current_user()
    # La colección no concede acceso por sí misma: se autoriza cada documento
    # y solo se muestran los metadatos permitidos por RBAC/ABAC (M3).
    docs = [
        doc
        for doc in list_documents()
        if authorize(user, "read", resource=f"document:{doc['id']}")
    ]
    return render_template(
        "m2_documents/list.html",
        title="Documentos",
        docs=docs,
    )


@bp.route("/documents/upload", methods=["GET", "POST"])
def upload_doc():
    user = current_user()
    if not authorize(user, "upload", resource="documents"):
        abort(403)

    if request.method == "POST":
        classification = request.form.get("classification", "").strip()
        manager_raw = request.form.get("assigned_manager_id", "").strip()
        assigned_manager_id = None
        if manager_raw:
            if not manager_raw.isdigit():
                flash("El ID del gerente asignado debe ser numérico.", "error")
                return (
                    render_template(
                        "m2_documents/upload.html",
                        title="Subir documento",
                        classifications=CLASSIFICATIONS,
                    ),
                    400,
                )
            assigned_manager_id = int(manager_raw)

        try:
            doc_id = save_uploaded_document(
                user=user,
                file_storage=request.files.get("file"),
                classification=classification,
                assigned_manager_id=assigned_manager_id,
            )
        except ValueError as exc:
            audit.log(
                action="upload",
                resource="documents",
                result="FAILED",
                detail=f"Subida rechazada: {exc}",
                username=_username(user),
            )
            flash(str(exc), "error")
            return (
                render_template(
                    "m2_documents/upload.html",
                    title="Subir documento",
                    classifications=CLASSIFICATIONS,
                ),
                400,
            )

        flash(
            "Documento cifrado y almacenado correctamente "
            f"(ID {doc_id}, AES-256-GCM).",
            "success",
        )
        return redirect(url_for("m2_documents.view_doc", doc_id=doc_id))

    return render_template(
        "m2_documents/upload.html",
        title="Subir documento",
        classifications=CLASSIFICATIONS,
    )


@bp.route("/documents/<int:doc_id>")
def view_doc(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if doc is None:
        abort(404)
    if not authorize(user, "read", resource=f"document:{doc_id}"):
        abort(403)
    return render_template(
        "m2_documents/detail.html",
        title=f"Detalle del documento #{doc_id}",
        doc=doc,
        file_exists=storage_exists(doc),
    )


@bp.route("/documents/<int:doc_id>/download")
def download_doc(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if doc is None:
        abort(404)
    if not authorize(user, "download", resource=f"document:{doc_id}"):
        abort(403)

    try:
        plaintext = load_plaintext(doc)
    except FileNotFoundError:
        flash(
            "El archivo cifrado no está disponible en storage/ "
            "(documento de metadatos sin archivo).",
            "error",
        )
        return redirect(url_for("m2_documents.view_doc", doc_id=doc_id))
    except DocumentIntegrityError as exc:
        audit.log(
            action="download",
            resource=f"document:{doc_id}",
            result="FAILED",
            detail=str(exc),
            username=_username(user),
        )
        abort(409, description=str(exc))

    return send_file(
        BytesIO(plaintext),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=doc["original_filename"],
    )


@bp.route("/documents/<int:doc_id>/verify-integrity", methods=["GET", "POST"])
def verify_integrity(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if doc is None:
        abort(404)
    if not authorize(user, "verify_integrity", resource=f"document:{doc_id}"):
        abort(403)

    result = verify_document(doc)
    if not result["ok"]:
        audit.log(
            action="verify_integrity",
            resource=f"document:{doc_id}",
            result="FAILED",
            detail=result["error"] or "Integridad comprometida.",
            username=_username(user),
        )
        flash("Verificación de integridad: se detectaron problemas.", "error")
    else:
        flash("Verificación de integridad exitosa: archivo íntegro.", "success")

    return render_template(
        "m2_documents/verify.html",
        title=f"Verificar integridad #{doc_id}",
        doc=doc,
        result=result,
    )
