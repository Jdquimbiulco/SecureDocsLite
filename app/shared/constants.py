"""Constantes de contrato de SecureDocs Lite (CONGELADO).

Cualquier cambio en este archivo requiere acuerdo previo de todo el equipo.
"""

from __future__ import annotations

# Roles permitidos en la tabla users
ROLES: tuple[str, ...] = ("admin", "gerente", "empleado")

# Clasificaciones permitidas en la tabla documents
CLASSIFICATIONS: tuple[str, ...] = ("publico", "interno", "confidencial")

# Resultados permitidos en la tabla audit_log
RESULTS: tuple[str, ...] = ("ALLOWED", "DENIED", "FAILED")

# Acciones estándar para autorización (M3) y auditoría (M3)
ACTIONS: tuple[str, ...] = (
    "upload",
    "read",
    "download",
    "verify_integrity",
    "sign",
    "verify_signature",
    "manage_users",
    "view_audit",
)

# Departamentos de ejemplo usados por el seed y las pruebas
DEFAULT_DEPARTMENTS: tuple[str, ...] = ("Finanzas", "TI", "Recursos Humanos", "Administración")
