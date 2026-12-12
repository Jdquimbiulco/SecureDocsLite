# Guía de Contribución — SecureDocs Lite

## Ramas de trabajo

Cada integrante trabaja exclusivamente en su rama:

| Módulo | Rama |
| --- | --- |
| Módulo 1 (Juan) | `feature/m1-auth` |
| Módulo 2 (Jerson) | `feature/m2-documents` |
| Módulo 3 (Erickoso) | `feature/m3-authz-audit` |
| Módulo 4 (JaGuaquin) | `feature/m4-signing-tls` |

## Reglas de edición

1. **Edita únicamente la carpeta de tu módulo**, tu archivo de tests (`tests/test_mN_*.py`) y tu documentación (`docs/modulo-N-*.md`).
2. **Archivos CONGELADOS** (solo se modifican con acuerdo explícito de todo el equipo):
   - `schema.sql`
   - `app/__init__.py`
   - `app/config.py`
   - `app/db.py`
   - `app/shared/constants.py`
   - `app/shared/repo.py`
   - `app/templates/base.html`
3. **Respetar los contratos**: no cambies la firma ni el formato de retorno de las funciones documentadas en `docs/CONTRATOS.md`.
4. **No importar internos de otro módulo**: usa únicamente las funciones de contrato expuestas (`service.py`, `crypto.py`, `signing.py`, `audit.py`) o `app/shared/`.

## Flujo de Pull Request

1. Actualiza tu rama desde `main` antes de abrir el PR.
2. Verifica que `pytest` pase (sin errores de import y con tus pruebas sin `skip` una vez implementadas).
3. Abre un Pull Request hacia `main`.
4. Al menos **otro integrante** debe revisar y aprobar el PR antes de hacer merge.

## Convención de commits

Usa mensajes claros y breves, indicando el módulo:

- `feat(m1): implementar login Argon2 y verificacion TOTP`
- `feat(m2): cifrado AES-256-GCM y verificacion de integridad`
- `feat(m3): reglas RBAC+ABAC en authorize()`
- `feat(m4): firma y verificacion RSA-3072`
- `test(m2): habilitar pruebas P04 y P05`
- `docs(m4): completar evidencias de Wireshark P10`

## Archivos prohibidos en Git

**NUNCA** subas al repositorio:

- `keys/` (claves AES, RSA, certificados TLS, códigos QR)
- `storage/` (documentos cifrados)
- `instance/` (base de datos SQLite `securedocs.db`)
- `.env`
- `.venv/`

Verifica siempre con `git status` antes de hacer commit.
