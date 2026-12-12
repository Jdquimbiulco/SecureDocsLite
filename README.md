# SecureDocs Lite

Proyecto universitario de Seguridad Informática para gestión segura de documentos. Diseñado para desarrollarse **en paralelo por 4 integrantes**, cada uno en su módulo independiente, mediante contratos fijos y *stubs* funcionales desde el primer día.

## Stack Tecnológico

- **Backend:** Python 3.11+, Flask (app factory + blueprints), SQLite (`sqlite3` estándar)
- **Frontend:** Plantillas Jinja2 con HTML/CSS simple (sin frameworks JS)
- **Seguridad:** `cryptography` (AES-256-GCM, RSA-3072), `argon2-cffi`, `pyotp`, `qrcode[pil]`, `flask-wtf` (CSRF)
- **Utilidades y pruebas:** `python-dotenv`, `pytest`

Sin Keycloak, sin servicios externos.

## Módulos y Responsables

| Módulo | Responsable | Carpeta | Rutas principales | Pruebas |
| --- | --- | --- | --- | --- |
| Módulo 1 — Usuarios y autenticación | Juan | `app/modules/m1_auth/` | `/auth/login`, `/auth/mfa`, `/auth/logout`, `/auth/mfa/setup`, `/admin/users` | P01, P02, P03 |
| Módulo 2 — Documentos y cifrado | Jerson | `app/modules/m2_documents/` | `/documents/`, `/documents/upload`, `/documents/<id>`, `/documents/<id>/download`, `/documents/<id>/verify-integrity` | P04, P05 |
| Módulo 3 — Autorización y auditoría | Erickoso | `app/modules/m3_authz_audit/` | `/admin/audit` | P08, P09, P11 |
| Módulo 4 — Firma RSA, HTTPS y Wireshark | JaGuaquin | `app/modules/m4_signing_tls/` | `/signatures/<doc_id>/sign`, `/signatures/<doc_id>/verify` | P06, P07, P10 (manual) |

## Instalación

```bash
python3 -m venv .venv
source .venv/bin/activate   # En Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

## Inicialización (primera vez)

```bash
python scripts/init_db.py      # Crea instance/securedocs.db desde schema.sql
python scripts/init_keys.py    # Genera clave AES-256 y par RSA-3072 en keys/
bash scripts/gen_cert.sh       # Genera certificado TLS autofirmado (requiere OpenSSL)
python scripts/seed.py         # Crea usuarios y 3 documentos ficticios de metadata + QR en keys/qr/
```

Contraseña de desarrollo de los usuarios sembrados (`admin`, `gerente`, `empleado1`, `empleado2`): `DevPassword123!`.

## Ejecución

```bash
python run.py
```

- Si existen `keys/cert.pem` y `keys/key.pem`, la app arranca en **`https://127.0.0.1:5000`**.
- Si no existen, arranca en **`http://127.0.0.1:5000`** mostrando una advertencia en consola.
- La ruta raíz `/` redirige a `/documents/`.

## Modo desarrollo con `DEV_FAKE_USER`

Mientras el Módulo 1 no tenga el login real terminado, puedes simular un usuario autenticado sin iniciar sesión:

```bash
DEV_FAKE_USER=admin python run.py
```

Valores disponibles tras ejecutar `scripts/seed.py`: `admin`, `gerente`, `empleado1` (Finanzas), `empleado2` (TI).

## Ejecutar pruebas

```bash
pytest
```

En el esqueleto inicial, las pruebas aparecen como `skipped` sin errores de importación y `tests/conftest.py` genera automáticamente el resumen en [`docs/resultados-pruebas.md`](docs/resultados-pruebas.md).

## Documentación clave

- [`docs/arquitectura.md`](docs/arquitectura.md) — Diagrama de arquitectura y modelo de datos (Mermaid)
- [`docs/CONTRATOS.md`](docs/CONTRATOS.md) — Contratos fijos entre módulos
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Flujo de ramas, PRs y archivos congelados
- [`docs/prompts/`](docs/prompts/) — Prompts listos para que cada integrante trabaje su módulo
