# SecureDocs Lite

Aplicación web de gestión documental segura desarrollada para **Seguridad Informática**, con autenticación en dos pasos (Argon2id + TOTP), cifrado en reposo (AES-256-GCM), verificación de integridad (SHA-256), firma digital (RSA-3072), control de acceso (RBAC + ABAC), auditoría UTC y transporte HTTPS/TLS.

## Stack

Python 3.11+ · Flask · SQLite (`sqlite3`) · Jinja2 · `cryptography` · `argon2-cffi` · `pyotp` · `qrcode[pil]` · `flask-wtf` · `pytest`

## Módulos y responsables

| Módulo | Responsable | Carpeta | Pruebas |
| --- | --- | --- | --- |
| M1 — Usuarios y autenticación | Juan | `app/modules/m1_auth/` | P01–P03 |
| M2 — Documentos y cifrado | Jerson | `app/modules/m2_documents/` | P04–P05 |
| M3 — Autorización y auditoría | Erickoso | `app/modules/m3_authz_audit/` | P08, P09, P11 |
| M4 — Firma RSA, HTTPS y Wireshark | JaGuaquin | `app/modules/m4_signing_tls/` | P06, P07, P10 |

---

## Opción 1: Levantar con Docker (recomendado para evaluación)

Requisitos: **Docker** y **Docker Compose**.

```bash
docker compose up --build
```

El contenedor inicializa automáticamente la base de datos SQLite, las claves AES-256 / RSA-3072, el certificado TLS autofirmado y los datos de prueba (`seed.py`).

- **URL:** `https://127.0.0.1:5000` *(aceptar advertencia de certificado autofirmado en el navegador)*
- **Detener:** `docker compose down`
- **Reiniciar BD desde cero:** `rm -rf instance/securedocs.db keys/* storage/* && docker compose up --build`

---

## Opción 2: Levantar en local (`venv`)

Requisitos: **Python 3.11+** y **OpenSSL**.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env

python scripts/init_db.py        # Crea instance/securedocs.db
python scripts/init_keys.py      # Genera clave AES-256 y par RSA-3072 en keys/
bash scripts/gen_cert.sh         # Genera certificado TLS en keys/
python scripts/seed.py           # Crea usuarios, QRs en keys/qr/ y docs de prueba

python run.py
```

Abre **`https://127.0.0.1:5000`** en tu navegador.

---

## Credenciales de prueba

Contraseña para todos los usuarios sembrados: **`DevPassword123!`**

| Usuario | Rol | Departamento | QR TOTP |
| --- | --- | --- | --- |
| `admin` | `admin` | Administración | `keys/qr/admin.png` |
| `gerente` | `gerente` | Finanzas | `keys/qr/gerente.png` |
| `empleado1` | `empleado` | Finanzas | `keys/qr/empleado1.png` |
| `empleado2` | `empleado` | TI | `keys/qr/empleado2.png` |

Escanea el archivo PNG de `keys/qr/` con **Google Authenticator** (o Aegis / Authy / Ente Auth) para obtener los códigos TOTP de 6 dígitos.

---

## Ejecutar pruebas automatizadas

```bash
pytest -v
```

*(Con Docker: `docker compose exec securedocs pytest -v`)*
