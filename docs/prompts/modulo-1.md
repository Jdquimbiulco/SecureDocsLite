# Prompt para el Módulo 1 — Usuarios y autenticación (Juan)

Copia y pega el siguiente bloque en tu agente:

---

```markdown
Implementa el **Módulo 1 (Usuarios y autenticación)** de **SecureDocs Lite** en la rama `feature/m1-auth`.

## Alcance (RF y pruebas)
- RF-01: Login con usuario y contraseña verificada con `argon2-cffi`.
- RF-02: Verificación de segundo factor TOTP con `pyotp`.
- RF-03: Configuración MFA mostrando el código QR con `qrcode[pil]`.
- RF-04: Logout seguro y protección de rutas con `login_required`.
- RF-05: Administración de usuarios (`/admin/users`) protegida con `authorize(user, "manage_users", "users")`.
- Pruebas asignadas: **P01, P02, P03** en `tests/test_m1_auth.py`.

## Archivos que PUEDES editar
- `app/modules/m1_auth/` (todos los archivos y plantillas Jinja2 del módulo)
- `tests/test_m1_auth.py`
- `docs/modulo-1-auth.md`

## Archivos que NO puedes editar (CONGELADOS o de otros módulos)
- `schema.sql`, `app/__init__.py`, `app/config.py`, `app/db.py`, `app/shared/`, `app/templates/base.html`, `docs/CONTRATOS.md`
- `app/modules/m2_documents/`, `app/modules/m3_authz_audit/`, `app/modules/m4_signing_tls/`
- `run.py`, `scripts/`

## Contratos
- **Expones** en `app/modules/m1_auth/service.py` (NO cambies las firmas):
  - `current_user() -> dict | None` (mantener soporte de `DEV_FAKE_USER` solo si está explícitamente definido para no romper a los otros módulos en desarrollo)
  - `login_required(view)`
  - `create_user(username, password, role, department) -> int`
- **Consumes**:
  - `app.shared.repo`: `get_user()`, `get_user_by_username()`
  - `app.shared.constants`: `ROLES`
  - `app.modules.m3_authz_audit.service.authorize(user, action, resource)` (actualmente STUB que devuelve `True` y registra en `audit_log`; haz `abort(403)` si devuelve `False`)
  - `app.modules.m3_authz_audit.audit.log(action, resource, result, detail="", username=None)` (ya funcional; úsalo para registrar login exitoso y fallos `FAILED`)

## Forma de trabajo
1. Avanza en pasos pequeños (primero `create_user` + `service.py`, luego `/auth/login` + `/auth/logout`, luego `/auth/mfa` + `/auth/mfa/setup`, luego `/admin/users`).
2. Prueba cada paso antes de pasar al siguiente.
3. Usa SQL parametrizado, protección CSRF de Flask-WTF, `session.clear()` al iniciar/cerrar sesión y mensajes de error genéricos (no revelar si existe el usuario).
4. Al terminar:
   - Quita los `@pytest.mark.skip` de `tests/test_m1_auth.py` e implementa P01, P02 y P03.
   - Ejecuta `pytest tests/test_m1_auth.py` y verifica que pasen.
   - Completa `docs/modulo-1-auth.md` con tus decisiones de diseño, resultados y limitaciones.
```
