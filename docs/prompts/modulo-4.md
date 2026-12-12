# Prompt para el Módulo 4 — Firma RSA, HTTPS y Wireshark (JaGuaquin)

Copia y pega el siguiente bloque en tu agente:

---

```markdown
Implementa el **Módulo 4 (Firma RSA, HTTPS y Wireshark)** de **SecureDocs Lite** en la rama `feature/m4-signing-tls`.

## Alcance (RF y pruebas)
- RF-14: Firmar el digest `sha256` YA guardado en la tabla `documents` usando **RSA-3072 (PSS + SHA-256)** y guardar la firma en la tabla `signatures` (`/signatures/<doc_id>/sign`).
- RF-15: Verificar firma digital recalculando el SHA-256 del archivo que se sube en `/signatures/<doc_id>/verify` (NO depender del descifrado del Módulo 2).
- RF-16: Refinar `run.py` y `scripts/gen_cert.sh` para servir HTTPS con `keys/cert.pem` y `keys/key.pem` y cabeceras/cookies seguras.
- RF-17: Ejecutar y documentar la captura manual de tráfico TLS con Wireshark (**P10**).
- Pruebas asignadas: **P06, P07** en `tests/test_m4_signing_tls.py`, y **P10 (manual)** en `docs/modulo-4-firma-https.md`.

## Archivos que PUEDES editar
- `app/modules/m4_signing_tls/` (todos los archivos y plantillas Jinja2 del módulo)
- `run.py`
- `scripts/gen_cert.sh`
- `tests/test_m4_signing_tls.py`
- `docs/modulo-4-firma-https.md`

## Archivos que NO puedes editar (CONGELADOS o de otros módulos)
- `schema.sql`, `app/__init__.py`, `app/config.py`, `app/db.py`, `app/shared/`, `app/templates/base.html`, `docs/CONTRATOS.md`
- `app/modules/m1_auth/`, `app/modules/m2_documents/`, `app/modules/m3_authz_audit/`
- `scripts/init_db.py`, `scripts/init_keys.py`, `scripts/seed.py`, `scripts/tamper.py`

## Contratos
- **Expones** en `app/modules/m4_signing_tls/signing.py` (NO cambies las firmas):
  - `sign_hash(hash_hex: str) -> bytes`
  - `verify_signature(hash_hex: str, signature: bytes) -> bool`
- **Consumes**:
  - `app.modules.m1_auth.service.current_user()` (puedes probar con `DEV_FAKE_USER=admin` o `gerente`)
  - `app.modules.m3_authz_audit.service.authorize(user, action, resource)` (actualmente STUB que devuelve `True` y audita; haz `abort(403)` si devuelve `False`)
  - `app.shared.repo`: `get_document()` (usa los 3 documentos ficticios sembrados por `scripts/seed.py`)

## Forma de trabajo
1. Avanza en pasos pequeños: primero `signing.py` (RSA-PSS + SHA-256 cargando `keys/rsa_private.pem` y `keys/rsa_public.pem`), luego `/signatures/<doc_id>/sign`, luego `/signatures/<doc_id>/verify`, luego refinar `run.py` y realizar la captura manual P10 en Wireshark.
2. Prueba cada paso antes de continuar. Usa SQL parametrizado y CSRF en formularios.
3. No leas ni descifres archivos del Módulo 2: para verificar, calcula `hashlib.sha256` del archivo subido por el usuario.
4. Al terminar:
   - Quita los `@pytest.mark.skip` de `tests/test_m4_signing_tls.py` e implementa P06 y P07.
   - Ejecuta `pytest tests/test_m4_signing_tls.py` y verifica que pasen.
   - Completa `docs/modulo-4-firma-https.md` incluyendo los resultados de P06, P07 y la evidencia de P10.
```
