# Reglas del proyecto SecureDocs Lite (siempre activas)

1. **Stack fijo**: Python 3.11+, Flask (app factory + blueprints), SQLite (`sqlite3` estándar), Jinja2 con HTML/CSS simple, `pytest`. No agregar Keycloak, servicios externos ni frameworks JS.
2. **Autorización centralizada**: toda decisión de acceso en rutas protegidas debe pasar por `app.modules.m3_authz_audit.service.authorize(user, action, resource)`. Si devuelve `False`, responder con `abort(403)`.
3. **Sin secretos en código**: nunca escribir claves, contraseñas reales, tokens, secretos TOTP ni certificados dentro del código fuente. Usar variables de entorno (`.env`) y archivos ignorados en `keys/`.
4. **SQL parametrizado**: todas las consultas SQLite deben usar marcadores `?`. Prohibido concatenar o interpolar variables en sentencias SQL.
5. **No criptografía propia**: usar únicamente primitivas estándar de `cryptography` (AES-256-GCM, RSA-3072 PSS), `argon2-cffi`, `pyotp` y `hashlib.sha256`.
6. **Límites del módulo**: editar únicamente los archivos del módulo asignado (y su test/doc correspondiente). No importar archivos internos de otros módulos; usar solo los contratos definidos en `docs/CONTRATOS.md`.
7. **Archivos congelados**: no modificar `schema.sql`, `app/__init__.py`, `app/config.py`, `app/db.py`, `app/shared/`, `app/templates/base.html` ni los contratos sin acuerdo previo de todo el equipo.
8. **Solo datos ficticios**: usar exclusivamente archivos y usuarios de prueba ficticios; nunca datos personales ni documentos reales.
