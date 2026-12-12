# Módulo 3: Autorización y auditoría

- **Responsable:** Erickoso
- **Rama:** `feature/m3-authz-audit`
- **Carpeta:** `app/modules/m3_authz_audit/`

## 1. Objetivo
Centralizar todas las decisiones de control de acceso mediante `authorize(user, action, resource)` combinando **RBAC** (por rol) y **ABAC** (atributos de documento, propietario, departamento, gerente asignado y acceso explícito en `document_access`), con principio *fail-closed* y registro completo en `audit_log`.

## 2. Requerimientos funcionales (RF) cubiertos
- [ ] RF-11: Función `authorize()` con política RBAC + ABAC y respuesta por defecto `False` (*deny by default*).
- [ ] RF-12: Registro estructurado en `audit_log` con marca de tiempo UTC (`ALLOWED`, `DENIED`, `FAILED`).
- [ ] RF-13: Vista `/admin/audit` restringida exclusivamente a `admin`, con filtros básicos opcionales.

## 3. Decisiones de diseño

### Plantilla de matriz de roles (RBAC)

| Acción | `admin` | `gerente` | `empleado` |
| --- | --- | --- | --- |
| `manage_users` | Permitido | Denegado | Denegado |
| `view_audit` | Permitido | Denegado | Denegado |
| `upload` | Permitido | Permitido | Permitido |
| `read` | Permitido | Según regla ABAC | Según regla ABAC |
| `download` | Permitido | Según regla ABAC | Según regla ABAC |
| `verify_integrity` | Permitido | Según regla ABAC | Según regla ABAC |
| `sign` | Permitido | Según regla ABAC | Denegado *(ajustar según política del grupo)* |
| `verify_signature` | Permitido | Según regla ABAC | Según regla ABAC |

### Plantilla de regla ABAC para documentos
Documentar y validar el orden de evaluación para un recurso `document`:
1. Si `user is None` → `DENIED`.
2. Si `user["role"] == "admin"` → `ALLOWED`.
3. Si `document["classification"] == "publico"` y acción es lectura/verificación → `ALLOWED`.
4. Si `document["owner_id"] == user["id"]` → `ALLOWED`.
5. Si `has_explicit_access(document["id"], user["id"])` → `ALLOWED`.
6. Si `user["role"] == "gerente"` y (`document["assigned_manager_id"] == user["id"]` o `document["department"] == user["department"]`) → `ALLOWED` *(refinar según política acordada)*.
7. Si `document["classification"] == "interno"` y `document["department"] == user["department"]` → `ALLOWED`.
8. En cualquier otro caso → `DENIED` (*fail-closed*).

## 4. Cómo probar
```bash
DEV_FAKE_USER=admin python run.py
pytest tests/test_m3_authz_audit.py
```

## 5. Tabla de pruebas

| ID | Objetivo | Precondiciones | Pasos | Resultado esperado | Resultado obtenido | Evidencia |
| --- | --- | --- | --- | --- | --- | --- |
| P08 | Denegación a documento confidencial ajeno | BD sembrada | 1. Usar usuario sin permiso sobre doc confidencial. 2. Intentar leer/descargar. | HTTP 403 y evento `DENIED` en `audit_log`. | *Pendiente* | *Pendiente* |
| P09 | Acceso permitido vía `document_access` (ABAC) | `empleado2` tiene acceso explícito al doc de Finanzas | 1. Con `empleado2`, acceder a `/documents/<id>`. | HTTP 200 y evento `ALLOWED` en `audit_log`. | *Pendiente* | *Pendiente* |
| P11 | Vista `/admin/audit` solo para `admin` | Eventos previos en `audit_log` | 1. Acceder con `empleado1`. 2. Acceder con `admin`. | Empleado recibe 403; admin ve tabla completa con UTC. | *Pendiente* | *Pendiente* |

## 6. Evidencias a capturar
- [ ] **Captura de pantalla:** respuesta HTTP 403 al intentar acceso no autorizado (P08).
- [ ] **Captura de pantalla:** acceso permitido a `empleado2` por regla ABAC (P09).
- [ ] **Captura de pantalla:** vista `/admin/audit` con eventos `ALLOWED`, `DENIED` y `FAILED` (P11).
- [ ] Salida de `pytest tests/test_m3_authz_audit.py` en verde.

## 7. Limitaciones conocidas
- *(Anotar p. ej. que `audit_log` en SQLite no es inmutable frente a un administrador con acceso directo al archivo `.db`.)*
