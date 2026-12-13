"""Rutas del Módulo 4 (Firma RSA, HTTPS y Wireshark - JaGuaquin).

- GET/POST ``/signatures/<doc_id>/sign``    Firma el SHA-256 registrado en `documents`.
- GET/POST ``/signatures/<doc_id>/verify``  Verifica la firma RSA contra un archivo
  subido por el usuario (o contra el hash firmado ya registrado).

La autorización siempre se evalúa en el backend con el Módulo 3:
- ``sign``              solo el gerente asignado al documento.
- ``verify_signature``  según RBAC/ABAC de lectura documental.
Toda decisión queda auditada por ``authorize()``; los fallos de firma o de
verificación se registran adicionalmente como ``FAILED``.
"""

from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from flask import (
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from app.db import get_db
from app.modules.m1_auth.service import current_user
from app.modules.m3_authz_audit import audit
from app.modules.m3_authz_audit.service import authorize
from app.modules.m4_signing_tls import bp
from app.modules.m4_signing_tls.signing import sign_hash, verify_signature
from app.shared.repo import get_document

_SIGNATURE_HISTORY_LIMIT = 8


def _username(user: Any) -> str | None:
    return user.get("username") if isinstance(user, dict) else None


def _signature_summary(row: Any) -> dict[str, Any] | None:
    """Convierte una fila de `signatures` en un dict apto para la plantilla.

    No expone el BLOB completo: solo tamaño y huella SHA-256 de la firma.
    """
    if row is None:
        return None
    data = dict(row)
    signature = bytes(data.pop("signature", b"") or b"")
    data["signature_size"] = len(signature)
    data["signature_fingerprint"] = hashlib.sha256(signature).hexdigest()[:16]
    data["signature"] = signature
    return data


def _fetch_signatures(doc_id: int) -> list[dict[str, Any]]:
    rows = get_db().execute(
        "SELECT s.id, s.document_id, s.signer_id, s.signed_hash, s.signature, "
        "       s.created_at, u.username AS signer_username "
        "FROM signatures AS s JOIN users AS u ON u.id = s.signer_id "
        "WHERE s.document_id = ? ORDER BY s.id DESC LIMIT ?",
        (doc_id, _SIGNATURE_HISTORY_LIMIT),
    ).fetchall()
    return [summary for row in rows if (summary := _signature_summary(row))]


def _keys_status() -> dict[str, bool]:
    keys_dir = current_app.config.get("KEYS_DIR")
    from pathlib import Path

    base = Path(keys_dir) if keys_dir else None
    return {
        "private": bool(base and (base / "rsa_private.pem").is_file()),
        "public": bool(base and (base / "rsa_public.pem").is_file()),
    }


@bp.route("/signatures/<int:doc_id>/sign", methods=["GET", "POST"])
def sign_doc(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if not authorize(user, "sign", resource=f"document:{doc_id}"):
        abort(403)
    if doc is None:  # Defensa en profundidad; authorize ya lo habría denegado.
        abort(404)

    if request.method == "POST":
        try:
            signature = sign_hash(doc["sha256"])
            db = get_db()
            cursor = db.execute(
                "INSERT INTO signatures (document_id, signer_id, signed_hash, signature) "
                "VALUES (?, ?, ?, ?)",
                (doc_id, user["id"], doc["sha256"], sqlite3.Binary(signature)),
            )
            db.commit()
        except (RuntimeError, ValueError, sqlite3.Error) as exc:
            audit.log(
                action="sign",
                resource=f"document:{doc_id}",
                result="FAILED",
                detail=f"No se pudo firmar el documento: {type(exc).__name__}.",
                username=_username(user),
            )
            flash(f"No se pudo firmar el documento: {exc}", "error")
            return redirect(url_for("m4_signing_tls.sign_doc", doc_id=doc_id))

        audit.log(
            action="sign",
            resource=f"document:{doc_id}",
            result="ALLOWED",
            detail=(
                "Firma RSA-PSS/SHA-256 almacenada "
                f"(signature_id={cursor.lastrowid}, signer_id={user['id']})."
            ),
            username=_username(user),
        )
        flash(
            "Documento firmado correctamente con RSA-3072 (RSA-PSS + SHA-256).",
            "success",
        )
        return redirect(url_for("m4_signing_tls.sign_doc", doc_id=doc_id))

    signatures = _fetch_signatures(doc_id)
    return render_template(
        "m4_signing_tls/sign.html",
        title=f"Firmar documento #{doc_id}",
        doc=doc,
        signatures=signatures,
        latest=signatures[0] if signatures else None,
        keys_status=_keys_status(),
    )


@bp.route("/signatures/<int:doc_id>/verify", methods=["GET", "POST"])
def verify_doc(doc_id: int):
    user = current_user()
    doc = get_document(doc_id)
    if not authorize(user, "verify_signature", resource=f"document:{doc_id}"):
        abort(403)
    if doc is None:
        abort(404)

    signatures = _fetch_signatures(doc_id)
    latest = signatures[0] if signatures else None
    result: dict[str, Any] | None = None

    if request.method == "POST":
        mode = request.form.get("mode", "file")
        computed_sha256: str | None = None
        uploaded_name: str | None = None

        if mode == "stored":
            if latest is None:
                result = {
                    "ok": False,
                    "mode": mode,
                    "error": "No existe una firma registrada para este documento.",
                }
            else:
                computed_sha256 = latest["signed_hash"]
        else:
            mode = "file"
            uploaded = request.files.get("file")
            if uploaded is None or not uploaded.filename:
                flash("Selecciona un archivo para verificar la firma.", "error")
                return redirect(url_for("m4_signing_tls.verify_doc", doc_id=doc_id))

            uploaded_name = uploaded.filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1][:120]
            max_bytes = int(current_app.config.get("MAX_CONTENT_LENGTH") or 10 * 1024 * 1024)
            data = uploaded.read(max_bytes + 1)
            if len(data) > max_bytes:
                flash("El archivo supera el tamaño máximo permitido (10 MB).", "error")
                return redirect(url_for("m4_signing_tls.verify_doc", doc_id=doc_id))
            computed_sha256 = hashlib.sha256(data).hexdigest()

        if result is None:
            if latest is None:
                result = {
                    "ok": False,
                    "mode": mode,
                    "error": "No existe una firma registrada para este documento.",
                }
            else:
                valid = verify_signature(computed_sha256 or "", latest["signature"])
                result = {
                    "ok": valid,
                    "mode": mode,
                    "uploaded_name": uploaded_name,
                    "computed_sha256": computed_sha256,
                    "signed_hash": latest["signed_hash"],
                    "registered_sha256": doc["sha256"],
                    "matches_signed_hash": computed_sha256 == latest["signed_hash"],
                    "matches_registered_sha256": computed_sha256 == doc["sha256"],
                    "signature_id": latest["id"],
                    "signer_username": latest["signer_username"],
                    "signed_at": latest["created_at"],
                    "signature_size": latest["signature_size"],
                    "signature_fingerprint": latest["signature_fingerprint"],
                }
                if not valid:
                    audit.log(
                        action="verify_signature",
                        resource=f"document:{doc_id}",
                        result="FAILED",
                        detail=(
                            "Firma RSA no válida para el archivo verificado "
                            f"(signature_id={latest['id']})."
                        ),
                        username=_username(user),
                    )

        if result and result.get("ok"):
            flash(
                "Firma válida: el archivo coincide con el hash firmado.",
                "success",
            )
        elif result:
            flash("Firma NO válida: el archivo o el hash fue alterado.", "error")

    return render_template(
        "m4_signing_tls/verify.html",
        title=f"Verificar firma del documento #{doc_id}",
        doc=doc,
        latest=latest,
        signatures=signatures,
        result=result,
    )
