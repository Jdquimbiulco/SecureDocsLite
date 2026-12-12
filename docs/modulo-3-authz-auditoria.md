# Módulo 3: Autorización y auditoría

Responsable: Erick Obando (Erickoso). Rama: `feature/m3-authz-audit`.

## Alcance y contratos

Implementa RF08 (RBAC + ABAC) y RF10 (auditoría) del enunciado docente.
Se conservan `authorize(user, action, resource=None) -> bool` y
`audit.log(action, resource, result, detail='', username=None) -> int`.
Los identificadores se validan antes de consultar SQLite; usuario y metadatos
se cotejan con la base de datos. La decisión se toma en el backend.

## Matriz aplicada

| Acción | Administrador | Gerente | Empleado |
| --- | --- | --- | --- |
| Administrar usuarios / consultar auditoría | Sí | No | No |
| Cargar | No | No | Sí |
| Leer / descargar / verificar integridad o firma | Propietario o permiso explícito | Propietario, permiso explícito, asignado, o público/interno de su departamento | Permiso explícito; sin él, mismo departamento y propietario o público/interno |
| Firmar | No | Solo gerente asignado | No |

Carga exclusiva del empleado y lectura público/interno dentro del departamento
son decisiones de diseño que concretan los permisos mínimos del enunciado.
Confidencial no se habilita por mera coincidencia de departamento.
Un empleado no cruza departamentos por ser dueño ni por clasificación pública.
La concesión en `document_access` permite esa excepción; su revocación se aplica
en la siguiente petición. No se incorpora una interfaz de concesión de permisos.
El administrador no tiene acceso global a documentos.

## Auditoría y vista

Cada decisión registra usuario, acción, recurso, fecha UTC, resultado y motivo.
Los resultados son ALLOWED, DENIED o FAILED. Una consulta SQLite fallida deniega;
si no se puede escribir auditoría, tampoco se concede permiso. No se garantiza
persistencia del evento cuando la propia base de datos está caída.
La bitácora indica autorización de la operación, no que el cifrado o firma haya
terminado; M2 y M4 deben registrar sus resultados de ejecución separadamente.
La función de registro admite también eventos de autenticación de M1.

`/admin/audit` es exclusiva de admin. Tiene filtros exactos por usuario, acción y
resultado, consultas parametrizadas, escape HTML y páginas de 50 eventos.
SQLite no ofrece inmutabilidad frente a quien controla el archivo de base de datos.

## Pruebas reproducibles

Desde la raíz del repositorio:

```bash
.venv/bin/python -m pytest tests/test_m3_authz_audit.py -q
.venv/bin/python -m pytest -q
```

| ID | Objetivo y precondiciones | Pasos | Esperado y obtenido |
| --- | --- | --- | --- |
| P08 | Usuarios y documentos ficticios del seed; admin sin permiso y empleado sin rol de firma | Consultar documento ajeno como admin; intentar firma como empleado | HTTP 403 y DENIED |
| P09 | Empleado de TI y documento de Finanzas | Quitar concesión, consultar; conceder, consultar; revocar, consultar | HTTP 403, 200 y 403 |
| P11 | Operaciones permitidas y denegadas previas | Consultar auditoría como empleado y admin; verificar filas | HTTP 403 y 200; eventos con usuario, recurso, acción, UTC y resultado |

La suite de M3 incluye sesión real con contraseña Argon2 y TOTP, sin
`DEV_FAKE_USER`, además de pruebas unitarias con el usuario simulado del fixture.
También cubre metadatos falsificados, identificadores inválidos o fuera de rango,
fallos de base de datos/auditoría, filtros, inyección SQL y escape HTML.
Evidencia técnica de esta revisión: carpeta `../Informe-Erickoso/evidencias/`
fuera del repositorio. Los HTTP 200 de detalle en P09 prueban autorización sobre metadatos del seed,
no descarga ni cifrado. M2 ya implementa cifrado en main 54b537d; M4 continúa
provisional y sus HTTP 200 no demuestran firma criptográfica.

Resultado del 12 de diciembre de 2026: **M3: 17 passed**. Suite completa:
**2 failed, 21 passed, 2 skipped**, sobre main `54b537d`.
P01 falla en la colección y P05 intenta cargar como admin, mientras la política
de mínimos de M3 solo permite upload al empleado. P04 de M2 sí pasa.
Para resolver P05, el responsable de M2 debe ejecutar ese escenario con empleado
propietario, o el equipo debe acordar ampliar la política de upload explícitamente.
No se amplían permisos únicamente para satisfacer una prueba.

## Integración pendiente con M1/M2

La ruta actual `/documents/` comprueba un permiso global y después muestra todos
los documentos. M3 deniega `authorize(user, 'read', 'documents')` para evitar
exponer metadatos sin autorización individual. Por ello la prueba P01 de M1
completa contraseña y MFA, pero falla al esperar HTTP 200 en esa colección.
La autenticación sí establece la sesión. No se debe resolver dando bypass a admin.

Cambio propuesto para el responsable de M2, antes de renderizar la colección:

```python
# Exigir primero sesión autenticada con login_required de M1.
user = current_user()
docs = [doc for doc in list_documents() if authorize(user, "read", doc)]
# Renderizar únicamente docs; conservar authorize por ID en detalle y descarga.
```

M1 puede conservar su redirección cuando M2 aplique el filtro. Hasta esa
integración, el acceso directo a un documento autorizado y a `/admin/audit`
funciona. Los módulos de compañeros y archivos congelados no fueron modificados.
