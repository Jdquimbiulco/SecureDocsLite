"""Contrato de autorización del Módulo 3 (Autorización y auditoría - Erickoso).

Firma FIJA (NO cambiar firma ni tipo de retorno):
- authorize(user: dict | None, action: str, resource: str | dict | None = None) -> bool

STUB INICIAL:
- Devuelve True para no bloquear a los demás módulos durante el desarrollo paralelo.
- Registra SIEMPRE el evento en audit_log usando audit.log() (funcional desde el día 1).
"""

from __future__ import annotations

from typing import Any

from app.modules.m3_authz_audit import audit


def _resource_label(resource: Any) -> str:
    """Normaliza la etiqueta del recurso para el registro de auditoría."""
    if resource is None:
        return "none"
    if isinstance(resource, dict):
        doc_id = resource.get("id")
        return f"document:{doc_id}" if doc_id is not None else "document"
    return str(resource)


def authorize(
    user: dict[str, Any] | None,
    action: str,
    resource: Any = None,
) -> bool:
    """Evalúa si el usuario puede ejecutar `action` sobre `resource` (RBAC + ABAC).

    Contrato:
        - user: dict {id, username, role, department} o None.
        - action: acción de app.shared.constants.ACTIONS.
        - resource: None, etiqueta str (p. ej. "document:1") o dict con metadatos del documento.
        - Retorno: True si está autorizado, False en caso contrario.
        - Debe registrar la decisión (ALLOWED/DENIED) en audit_log mediante audit.log().

    STUB INICIAL (Módulo 3 - Erickoso):
        Permite todo temporalmente y registra en audit_log con detalle "STUB".
        TODO (Módulo 3 - Erickoso): implementar reglas reales RBAC + ABAC (fail-closed).
    """
    username = user.get("username") if isinstance(user, dict) else None
    audit.log(
        action=action,
        resource=_resource_label(resource),
        result="ALLOWED",
        detail="STUB: autorización temporal permitida (pendiente Módulo 3)",
        username=username,
    )
    return True
