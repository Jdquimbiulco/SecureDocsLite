"""Pruebas del Módulo 3: Autorización y auditoría (Erickoso).

Casos asignados: P08, P09, P11.
Al completar el módulo, quitar los decoradores @pytest.mark.skip e implementar los asserts.
"""

from __future__ import annotations

import pytest


@pytest.mark.caso(id="P08", objetivo="Denegación RBAC/ABAC a documento confidencial de otro departamento")
@pytest.mark.skip(reason="pendiente módulo 3")
def test_p08_acceso_denegado_otro_departamento(client):
    """Objetivo: Verificar que un empleado no puede acceder a documentos restringidos sin permiso.

    Pasos:
        1. Usar login_as(client, "empleado1") (Finanzas) o un usuario sin acceso explícito.
        2. Intentar leer o descargar un documento confidencial ajeno.
        3. Consultar audit_log.
    Resultado esperado:
        - authorize() devuelve False y la ruta responde HTTP 403.
        - Se registra un evento DENIED en audit_log.
    """
    pass


@pytest.mark.caso(id="P09", objetivo="Acceso permitido mediante regla ABAC explícita (document_access)")
@pytest.mark.skip(reason="pendiente módulo 3")
def test_p09_acceso_permitido_abac(client):
    """Objetivo: Verificar que el acceso explícito en document_access habilita lectura/descarga.

    Pasos:
        1. Usar login_as(client, "empleado2") (TI), que tiene document_access al doc de Finanzas sembrado.
        2. Evaluar authorize() / acceder a /documents/<id>.
        3. Consultar audit_log.
    Resultado esperado:
        - authorize() devuelve True y la ruta responde HTTP 200.
        - Se registra un evento ALLOWED en audit_log.
    """
    pass


@pytest.mark.caso(id="P11", objetivo="Registro y visualización de eventos en audit_log (solo admin)")
@pytest.mark.skip(reason="pendiente módulo 3")
def test_p11_auditoria_y_control_de_vista(client):
    """Objetivo: Verificar que solo admin puede ver /admin/audit y que los eventos se persisten.

    Pasos:
        1. Con un usuario empleado, solicitar GET /admin/audit.
        2. Con admin, solicitar GET /admin/audit.
    Resultado esperado:
        - Empleado recibe HTTP 403.
        - Admin recibe HTTP 200 y visualiza los eventos con timestamp UTC, usuario, acción y resultado.
    """
    pass
