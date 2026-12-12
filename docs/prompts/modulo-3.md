# Prompt para el Módulo 3 — Autorización y auditoría (Erickoso)

Copia y pega el siguiente bloque en tu agente:

---

```markdown
Implementa el **Módulo 3 (Autorización y auditoría)** de **SecureDocs Lite** en la rama `feature/m3-authz-audit`.

## Alcance (RF y pruebas)
- RF-11: Implementar `authorize(user, action, resource=None) -> bool` con reglas **RBAC + ABAC** y política *fail-closed* (denegar por defecto).
- RF-12: Registrar toda decisión (`ALLOWED`, `DENIED`, `FAILED`) en `audit_log` con marca de tiempo UTC mediante `audit.log()`.
- RF-13: Completar la vista `/admin/audit` restringida a `admin`, con filtros básicos (usuario, acción, resultado).
- Pruebas asignadas: **P08, P09, P11** en `tests/test_m3_authz_audit.py`.

## Archivos que PUEDES editar
- `app/modules/m3_authz_audit/` (todos los archivos y plantillas Jinja2 del módulo)
- `tests/test_m3_authz_audit.py`
- `docs/modulo-3-authz-auditoria.md`

## Archivos que NO puedes editar (CONGELADOS o de otros módulos)
- `schema.sql`, `app/__init__.py`, `app/config.py`, `app/db.py`, `app/shared/`, `app/templates/base.html`, `docs/CONTRATOS.md`
- `app/modules/m1_auth/`, `app/modules/m2_documents/`, `app/modules/m4_signing_tls/`
- `run.py`, `scripts/`

## Contratos
- **Expones** (NO cambies las firmas):
  - `app/modules/m3_authz_audit/service.py`: `authorize(user, action, resource=None) -> bool`
  - `app/modules/m3_authz_audit/audit.py`: `log(action, resource, result, detail="", username=None) -> int` (ya funciona; mejóralo solo si no rompes su firma)
- **Consumes**:
  - `app.modules.m1_auth.service.current_user()` (puedes probar con `DEV_FAKE_USER=empleado1`, `empleado2`, `gerente`, `admin`)
  - `app.shared.repo`: `get_document()`, `has_explicit_access()`
  - `app.shared.constants`: `ROLES`, `ACTIONS`, `CLASSIFICATIONS`, `RESULTS`
  - Los 3 documentos ficticios sembrados por `scripts/seed.py` (incluye un `assigned_manager_id` y un `document_access` explícito para `empleado2`).

## Forma de trabajo
1. Avanza en pasos pequeños: primero define y documenta la matriz RBAC y la regla ABAC en `docs/modulo-3-authz-auditoria.md`, luego implementa `authorize()` (aceptando tanto `resource` como `dict` de documento o etiqueta `"document:<id>"`), luego mejora `/admin/audit`.
2. Prueba cada paso usando `DEV_FAKE_USER` con los 4 usuarios semilla.
3. Asegúrate de que el principio *fail-closed* se cumpla: si `user` es `None`, el rol/acción es desconocido o el documento no existe, `authorize()` devuelve `False` y registra `DENIED`.
4. Al terminar:
   - Quita los `@pytest.mark.skip` de `tests/test_m3_authz_audit.py` e implementa P08, P09 y P11.
   - Ejecuta `pytest tests/test_m3_authz_audit.py` y verifica que pasen.
   - Completa `docs/modulo-3-authz-auditoria.md`.
```
