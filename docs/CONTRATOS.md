# Contratos entre Módulos — SecureDocs Lite (CONGELADO)

Este documento define las **firmas fijas** que permiten a los 4 integrantes avanzar en paralelo sin bloquearse. Cualquier dueño puede reemplazar la implementación interna de su módulo **sin alterar la firma ni el formato de retorno**.

> **Regla fundamental:** ningún módulo importa archivos internos de otro módulo. Solo se importan las funciones de contrato aquí listadas y los utilitarios de `app/shared/`.

---

## 1. Capa compartida (`app/shared/` — CONGELADO)

### `app/shared/constants.py`
- `ROLES = ("admin", "gerente", "empleado")`
- `CLASSIFICATIONS = ("publico", "interno", "confidencial")`
- `RESULTS = ("ALLOWED", "DENIED", "FAILED")`
- `ACTIONS = ("upload", "read", "download", "verify_integrity", "sign", "verify_signature", "manage_users", "view_audit")`

### `app/shared/repo.py` (funcional desde el día 1)
Solo contiene consultas SQL parametrizadas simples:
- `get_user(user_id: int) -> dict | None`
- `get_user_by_username(username: str) -> dict | None`
- `get_document(document_id: int) -> dict | None`
- `list_documents() -> list[dict]`
- `has_explicit_access(document_id: int, user_id: int) -> bool`

---

## 2. Módulo 1 — Usuarios y autenticación (`app/modules/m1_auth/service.py`)

- `current_user() -> dict | None`
  - Retorna `{"id": int, "username": str, "role": str, "department": str}` o `None`.
  - **Stub actual:** si existe la variable de entorno `DEV_FAKE_USER=<username>`, lee ese usuario desde SQLite; si no, lee `session["user_id"]`.
- `login_required(view) -> Callable`
  - Decorador que redirige a `/auth/login` si `current_user()` es `None`.
- `create_user(username: str, password: str, role: str, department: str) -> int`
  - Crea un usuario (Argon2 + secreto TOTP) y devuelve su `id`.
  - **Stub actual:** lanza `NotImplementedError`.

---

## 3. Módulo 2 — Documentos y cifrado (`app/modules/m2_documents/crypto.py`)

- `encrypt_bytes(plaintext: bytes) -> tuple[bytes, bytes]`
  - Retorna `(nonce, ciphertext)` cifrado con AES-256-GCM.
  - **Stub actual:** lanza `NotImplementedError`.
- `decrypt_bytes(nonce: bytes, ciphertext: bytes) -> bytes`
  - Descifra y verifica el tag GCM; retorna `plaintext`.
  - **Stub actual:** lanza `NotImplementedError`.
- `sha256_hex(data: bytes) -> str`
  - Retorna digest SHA-256 hexadecimal en minúsculas (64 caracteres).
  - **Stub actual:** lanza `NotImplementedError`.

> Los demás módulos **nunca** importan `crypto.py`; consultan metadatos con `app.shared.repo.get_document()`.

---

## 4. Módulo 3 — Autorización y auditoría (`app/modules/m3_authz_audit/`)

### `service.py`
- `authorize(user: dict | None, action: str, resource: Any = None) -> bool`
  - Evalúa permisos RBAC + ABAC y registra la decisión en `audit_log`.
  - **Stub actual:** devuelve `True` y registra el evento en `audit_log` con detalle `"STUB: ..."`. Las rutas hacen `abort(403)` cuando devuelve `False`.

### `audit.py` (funcional desde el día 1)
- `log(action: str, resource: str, result: str, detail: str = "", username: str | None = None) -> int`
  - Inserta una fila en `audit_log` con `timestamp` UTC ISO-8601 y retorna su `id`.
  - Valida que `result` pertenezca a `RESULTS` (`ALLOWED`, `DENIED`, `FAILED`).

---

## 5. Módulo 4 — Firma RSA y TLS (`app/modules/m4_signing_tls/signing.py`)

- `sign_hash(hash_hex: str) -> bytes`
  - Firma un digest SHA-256 (hex) usando la clave privada RSA-3072 (`keys/rsa_private.pem`).
  - **Stub actual:** lanza `NotImplementedError`.
- `verify_signature(hash_hex: str, signature: bytes) -> bool`
  - Verifica la firma contra la clave pública RSA-3072 (`keys/rsa_public.pem`).
  - **Stub actual:** lanza `NotImplementedError`.

> El Módulo 4 firma el `sha256` **ya almacenado** en `documents` y, para verificar, calcula el hash del archivo subido. **No depende** del descifrado del Módulo 2.
