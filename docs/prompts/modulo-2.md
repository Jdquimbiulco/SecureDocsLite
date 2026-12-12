# Prompt para el Módulo 2 — Documentos y cifrado (Jerson)

Copia y pega el siguiente bloque en tu agente:

---

```markdown
Implementa el **Módulo 2 (Documentos y cifrado)** de **SecureDocs Lite** en la rama `feature/m2-documents`.

## Alcance (RF y pruebas)
- RF-06: Subida segura de archivos (`/documents/upload`) con nombre almacenado aleatorio en `storage/`.
- RF-07: Cifrado/descifrado **AES-256-GCM** con nonce único de 12 bytes usando `keys/aes_master.key`.
- RF-08: Cálculo y registro de `sha256` en la tabla `documents`.
- RF-09: Listado (`/documents/`), detalle (`/documents/<id>`) y descarga (`/documents/<id>/download`) verificando integridad.
- RF-10: Verificación de integridad (`/documents/<id>/verify-integrity`) y utilidad `scripts/tamper.py`.
- Pruebas asignadas: **P04, P05** en `tests/test_m2_documents.py`.

## Archivos que PUEDES editar
- `app/modules/m2_documents/` (todos los archivos y plantillas Jinja2 del módulo)
- `scripts/tamper.py`
- `tests/test_m2_documents.py`
- `docs/modulo-2-documentos.md`

## Archivos que NO puedes editar (CONGELADOS o de otros módulos)
- `schema.sql`, `app/__init__.py`, `app/config.py`, `app/db.py`, `app/shared/`, `app/templates/base.html`, `docs/CONTRATOS.md`
- `app/modules/m1_auth/`, `app/modules/m3_authz_audit/`, `app/modules/m4_signing_tls/`
- `run.py`, `scripts/init_db.py`, `scripts/init_keys.py`, `scripts/gen_cert.sh`, `scripts/seed.py`

## Contratos
- **Expones** en `app/modules/m2_documents/crypto.py` (NO cambies las firmas):
  - `encrypt_bytes(plaintext: bytes) -> tuple[bytes, bytes]`  # (nonce, ciphertext)
  - `decrypt_bytes(nonce: bytes, ciphertext: bytes) -> bytes`
  - `sha256_hex(data: bytes) -> str`
- **Consumes**:
  - `app.modules.m1_auth.service.current_user()` (puedes probar usando `DEV_FAKE_USER=admin` o `empleado1`)
  - `app.modules.m3_authz_audit.service.authorize(user, action, resource)` (actualmente STUB que devuelve `True` y audita; haz `abort(403)` si devuelve `False`)
  - `app.modules.m3_authz_audit.audit.log(...)` (para eventos de integridad fallida)
  - `app.shared.repo`: `get_document()`, `list_documents()`
  - `app.shared.constants`: `CLASSIFICATIONS`

## Forma de trabajo
1. Avanza en pasos pequeños: primero `crypto.py` (y sus pruebas unitarias), luego subida/listado/detalle, luego descarga y verificación de integridad, finalmente `scripts/tamper.py`.
2. Prueba cada paso antes de continuar. Usa `DEV_FAKE_USER=admin` para probar en navegador.
3. Evita path traversal (`secure_filename` para `original_filename` y UUID para `stored_filename`). Usa SQL parametrizado y CSRF en formularios.
4. Al terminar:
   - Quita los `@pytest.mark.skip` de `tests/test_m2_documents.py` e implementa P04 y P05.
   - Ejecuta `pytest tests/test_m2_documents.py` y verifica que pasen.
   - Completa `docs/modulo-2-documentos.md` con tus decisiones de diseño, resultados y limitaciones.
```
