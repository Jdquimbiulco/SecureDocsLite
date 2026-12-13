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

Resultado del 12 de diciembre de 2026 tras integrar M2 + M3: **24 passed,
2 skipped** (P06/P07 de M4 continúan pendientes). La suite completa queda verde
sin omitir ni relajar reglas de autorización.

## Integración resuelta con M1/M2

La ruta `/documents/` ya no muestra todos los metadatos: M2 autoriza cada
documento antes de renderizar la colección, de modo que P01 completa contraseña,
TOTP y obtiene HTTP 200 con únicamente los documentos permitidos. No se añadió
un bypass de administrador.

```python
# app/modules/m2_documents/routes.py
user = current_user()
docs = [
    doc for doc in list_documents()
    if authorize(user, "read", resource=f"document:{doc['id']}")
]
# El detalle, la descarga y la verificación conservan su authorize por ID.
```

La prueba P05 de M2 se ejecuta ahora con `empleado1` como propietario, coherente
con la matriz de roles (el administrador no carga documentos). El escenario de
manipulación, la detección GCM/SHA-256 y la auditoría FAILED no cambian.
Se añadió una prueba de integración que verifica que el listado no filtra
metadatos de otros departamentos y que respeta `document_access`.
