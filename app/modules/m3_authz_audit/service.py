"""Contrato de autorización del Módulo 3 (Autorización y auditoría - Erickoso).

Firma FIJA (NO cambiar firma ni tipo de retorno):
- authorize(user: dict | None, action: str, resource: str | dict | None = None) -> bool

Política: RBAC + ABAC, *fail-closed*. Toda decisión se registra en audit_log
(ALLOWED/DENIED; FAILED ante error interno de consulta). El recurso documental
se recarga siempre desde la base de datos para no confiar en metadatos externos.
"""

from __future__ import annotations

import logging
import re
import sqlite3
from typing import Any

from app.modules.m3_authz_audit import audit
from app.shared.constants import ACTIONS, CLASSIFICATIONS, ROLES
from app.shared.repo import get_document, get_user, has_explicit_access

_LOGGER = logging.getLogger(__name__)

# Etiqueta canónica: "document:" + entero decimal positivo sin ceros a la izquierda.
_DOCUMENT_LABEL_RE = re.compile(r"^document:([1-9][0-9]*)$")
_READ_ACTIONS = frozenset({"read", "download", "verify_integrity", "verify_signature"})

# Motivos fijos: nunca incluyen credenciales, metadatos sensibles ni SQL.
_REASON_INVALID_USER = "Usuario no válido o incompleto."
_REASON_UNCONFIRMED_USER = "Usuario no confirmado en la base de datos."
_REASON_UNKNOWN_ACTION = "Acción no reconocida."
_REASON_INVALID_RESOURCE = "Recurso no válido."
_REASON_MISSING_DOCUMENT = "Documento no encontrado."
_REASON_INVALID_DOCUMENT = "Metadatos del documento no válidos."
_REASON_LOOKUP_FAILED = "Error interno al consultar datos de autorización."
_REASON_DENIED = "Acceso denegado por política."
_REASON_ALLOWED = "Permiso concedido por política."
_REASON_COLLECTION_DENIED = (
    "Lectura de colección denegada; debe autorizarse cada documento individualmente."
)


def _is_positive_int(value: Any) -> bool:
    """Identificador positivo representable en SQLite; bool queda excluido."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 2**63 - 1


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _safe_username(user: Any) -> str | None:
    if isinstance(user, dict):
        username = user.get("username")
        if _is_nonempty_str(username):
            return username
    return None


def _resource_label(resource: Any) -> str:
    """Etiqueta segura para auditoría; nunca serializa un dict completo."""
    if resource is None:
        return "none"
    if isinstance(resource, str):
        if resource in ("documents", "users", "audit"):
            return resource
        doc_id = _document_id_from_resource(resource)
        return f"document:{doc_id}" if doc_id is not None else "invalid"
    if isinstance(resource, dict):
        doc_id = resource.get("id")
        if _is_positive_int(doc_id):
            return f"document:{doc_id}"
        return "invalid"
    return "invalid"


def _action_label(action: Any) -> str:
    return action if isinstance(action, str) and action in ACTIONS else "invalid"


def _record(
    action: str,
    resource: str,
    result: str,
    detail: str,
    username: str | None,
) -> bool:
    """Registra el evento. Devuelve True solo si la auditoría se persistió."""
    try:
        audit.log(
            action=action,
            resource=resource,
            result=result,
            detail=detail,
            username=username,
        )
        return True
    except Exception as exc:  # La auditoría es obligatoria: cualquier fallo => fail-closed.
        _LOGGER.warning(
            "No se pudo registrar el evento de auditoría (%s).", type(exc).__name__
        )
        return False


def _deny(
    action: str, resource: str, detail: str, username: str | None
) -> bool:
    _record(action, resource, "DENIED", detail, username)
    return False


def _allow(
    action: str, resource: str, detail: str, username: str | None
) -> bool:
    # Si audit.log falla, no se concede el permiso.
    return _record(action, resource, "ALLOWED", detail, username)


def _failed(
    action: str, resource: str, detail: str, username: str | None
) -> bool:
    _record(action, resource, "FAILED", detail, username)
    return False


def _valid_user_shape(user: Any) -> bool:
    if not isinstance(user, dict):
        return False
    if not _is_positive_int(user.get("id")):
        return False
    if not _is_nonempty_str(user.get("username")):
        return False
    if user.get("role") not in ROLES:
        return False
    if not _is_nonempty_str(user.get("department")):
        return False
    return True


def _public_user(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "department": row["department"],
    }


def _document_id_from_resource(resource: Any) -> int | None:
    """Acepta dict con id entero positivo o etiqueta canónica document:<id>."""
    if isinstance(resource, dict):
        doc_id = resource.get("id")
        return doc_id if _is_positive_int(doc_id) else None
    if isinstance(resource, str):
        match = _DOCUMENT_LABEL_RE.fullmatch(resource)
        if match and len(match.group(1)) <= 19:
            doc_id = int(match.group(1))
            return doc_id if _is_positive_int(doc_id) else None
    return None


def _valid_document(document: Any, expected_id: int) -> bool:
    if not isinstance(document, dict):
        return False
    if document.get("id") != expected_id or not _is_positive_int(document.get("id")):
        return False
    if not _is_positive_int(document.get("owner_id")):
        return False
    assigned = document.get("assigned_manager_id")
    if assigned is not None and not _is_positive_int(assigned):
        return False
    if not _is_nonempty_str(document.get("department")):
        return False
    if document.get("classification") not in CLASSIFICATIONS:
        return False
    return True


def _read_document_allowed(
    role: str,
    user_id: int,
    department: str,
    document: dict[str, Any],
    explicit_access: bool,
) -> bool:
    """Regla ABAC de lectura/verificación sobre un documento canónico."""
    classification = document["classification"]

    # Acceso explícito: excepción válida incluso entre departamentos.
    if explicit_access:
        return True

    # Asignación explícita de gerente: excepción válida entre departamentos.
    if role == "gerente" and document["assigned_manager_id"] == user_id:
        return True

    # La frontera departamental obligatoria se aplica al empleado.
    # Para admin/gerente, la propiedad es una autorización documental concreta.
    if role in ("admin", "gerente") and document["owner_id"] == user_id:
        return True

    # Para empleado, ni propiedad ni clasificación evaden la frontera.
    # Para gerente no propietario, público/interno exige mismo departamento.
    if document["department"] != department:
        return False

    is_owner = document["owner_id"] == user_id

    if role == "admin":
        # Sin bypass global: admin solo por propiedad (o acceso explícito).
        return is_owner

    if role == "gerente":
        if is_owner:
            return True
        # Confidencial del mismo departamento exige propiedad/asignación/explícito.
        return classification in ("publico", "interno")

    if role == "empleado":
        return is_owner or classification in ("publico", "interno")

    return False


def authorize(
    user: dict[str, Any] | None,
    action: str,
    resource: Any = None,
) -> bool:
    """Evalúa si el usuario puede ejecutar `action` sobre `resource` (RBAC + ABAC).

    Contrato:
        - user: dict {id, username, role, department} o None.
        - action: acción de app.shared.constants.ACTIONS.
        - resource: None, etiqueta str ("document:1", "documents", "users", "audit")
          o dict con al menos {"id": <int>}; los metadatos del dict NO se confían.
        - Retorno: True si está autorizado, False en caso contrario.
        - Registra SIEMPRE la decisión (ALLOWED/DENIED) o el fallo (FAILED).
    """
    username = _safe_username(user)
    action_label = _action_label(action)
    resource_label = _resource_label(resource)

    if not isinstance(action, str) or action not in ACTIONS:
        return _deny(action_label, resource_label, _REASON_UNKNOWN_ACTION, username)

    if not _valid_user_shape(user):
        return _deny(action, resource_label, _REASON_INVALID_USER, username)

    # Confirmación contra la BD: los campos públicos del dict deben coincidir.
    try:
        db_user = _public_user(get_user(user["id"]))
    except sqlite3.Error:
        return _failed(action, resource_label, _REASON_LOOKUP_FAILED, username)

    if db_user is None:
        return _deny(action, resource_label, _REASON_UNCONFIRMED_USER, username)
    if (
        db_user["username"] != user["username"]
        or db_user["role"] != user["role"]
        or db_user["department"] != user["department"]
    ):
        return _deny(action, resource_label, _REASON_UNCONFIRMED_USER, username)

    # A partir de aquí se usan exclusivamente los valores canónicos.
    role = db_user["role"]
    user_id = db_user["id"]
    department = db_user["department"]
    username = db_user["username"]

    # --- Acciones administrativas (RBAC puro) ---
    if action == "manage_users":
        if role == "admin" and resource == "users":
            return _allow(action, resource_label, _REASON_ALLOWED, username)
        return _deny(action, resource_label, _REASON_DENIED, username)

    if action == "view_audit":
        if role == "admin" and resource == "audit":
            return _allow(action, resource_label, _REASON_ALLOWED, username)
        return _deny(action, resource_label, _REASON_DENIED, username)

    if action == "upload":
        # Decisión conservadora: solo empleado, con resource documents/None.
        if role == "empleado" and (resource is None or resource == "documents"):
            return _allow(action, resource_label, _REASON_ALLOWED, username)
        return _deny(action, resource_label, _REASON_DENIED, username)

    # --- Acciones documentales ---
    if action in _READ_ACTIONS:
        if resource == "documents":
            return _deny(
                action, resource_label, _REASON_COLLECTION_DENIED, username
            )
        if resource in ("users", "audit"):
            return _deny(action, resource_label, _REASON_INVALID_RESOURCE, username)

    doc_id = _document_id_from_resource(resource)
    if doc_id is None:
        return _deny(action, resource_label, _REASON_INVALID_RESOURCE, username)

    try:
        document = get_document(doc_id)
    except sqlite3.Error:
        return _failed(action, resource_label, _REASON_LOOKUP_FAILED, username)

    if document is None:
        return _deny(action, resource_label, _REASON_MISSING_DOCUMENT, username)
    if not _valid_document(document, doc_id):
        return _deny(action, resource_label, _REASON_INVALID_DOCUMENT, username)

    if action == "sign":
        # Solo el gerente expresamente asignado al documento puede firmar.
        if role == "gerente" and document["assigned_manager_id"] == user_id:
            return _allow(action, resource_label, _REASON_ALLOWED, username)
        return _deny(action, resource_label, _REASON_DENIED, username)

    if action in _READ_ACTIONS:
        try:
            explicit = has_explicit_access(doc_id, user_id)
        except sqlite3.Error:
            return _failed(action, resource_label, _REASON_LOOKUP_FAILED, username)
        if _read_document_allowed(
            role, user_id, department, document, explicit
        ):
            return _allow(action, resource_label, _REASON_ALLOWED, username)
        return _deny(action, resource_label, _REASON_DENIED, username)

    # Cualquier acción no contemplada (defensa en profundidad).
    return _deny(action, resource_label, _REASON_DENIED, username)
