# Módulo 1: Usuarios y autenticación

- **Responsable:** Juan
- **Rama:** `feature/m1-auth`
- **Carpeta:** `app/modules/m1_auth/`

## 1. Objetivo
Implementar la gestión de usuarios, el almacenamiento seguro de contraseñas con Argon2, la autenticación multifactor TOTP (RFC 6238), el manejo seguro de sesiones de Flask y la administración de usuarios para el rol `admin`.

## 2. Requerimientos funcionales (RF) cubiertos
- [x] RF-01: Inicio de sesión con usuario y contraseña verificada con `argon2-cffi`.
- [x] RF-02: Verificación de segundo factor TOTP mediante `pyotp`.
- [x] RF-03: Configuración de MFA mediante código QR (`qrcode[pil]`) y opción para regenerar secreto.
- [x] RF-04: Cierre de sesión seguro (`session.clear()`) y protección de rutas mediante `login_required`.
- [x] RF-05: Administración de usuarios (`/admin/users`) restringida mediante `authorize(user, "manage_users", resource="users")`.

## 3. Decisiones de diseño
- **Hashing de contraseñas (`argon2-cffi`)**: se usa `PasswordHasher()` con sus parámetros seguros por defecto y actualización automática (`check_needs_rehash`). Para mitigar enumeración de usuarios por tiempo de respuesta, cuando el usuario no existe se verifica contra un hash ficticio precalculado (`_DUMMY_HASH`).
- **Autenticación en dos pasos real**: `/auth/login` **no** asigna `session["user_id"]`; únicamente guarda `session["pending_user_id"]` tras limpiar la sesión previa. Solo al validar el código TOTP en `/auth/mfa` se ejecuta nuevamente `session.clear()` y se establece `session["user_id"]` (mitigando fijación de sesión).
- **TOTP (`pyotp`)**: códigos numéricos de 6 dígitos validados con `valid_window=1` para tolerar pequeñas variaciones de reloj. El QR en `/auth/mfa/setup` se sirve como `data:image/png;base64,...` generado en memoria con `qrcode[pil]`, sin escribir archivos temporales.
- **Mensajes genéricos y auditoría**: ante credenciales inválidas se responde HTTP `401` con `"Usuario o contraseña incorrectos."` sin revelar si la cuenta existe, registrando el evento con `result="FAILED"` en `audit_log`.
- **Protección CSRF y SQL parametrizado**: todos los formularios incluyen `{{ csrf_token() }}` y todas las consultas usan marcadores `?`.
- **Compatibilidad paralela**: `current_user()` conserva el soporte de `DEV_FAKE_USER` únicamente si la variable de entorno está definida, permitiendo que M2, M3 y M4 sigan probando de forma independiente.

## 4. Cómo probar
```bash
# Ejecutar pruebas del Módulo 1
.venv/bin/pytest tests/test_m1_auth.py -v

# Probar manualmente el login real (sin DEV_FAKE_USER)
unset DEV_FAKE_USER
.venv/bin/python run.py
```
Credenciales semilla creadas por `scripts/seed.py`: `admin`, `gerente`, `empleado1`, `empleado2` con contraseña `DevPassword123!` y sus códigos QR en `keys/qr/<username>.png`.

## 5. Tabla de pruebas

| ID | Objetivo | Precondiciones | Pasos | Resultado esperado | Resultado obtenido | Evidencia |
| --- | --- | --- | --- | --- | --- | --- |
| P01 | Login válido con Argon2 y TOTP | BD inicializada y sembrada | 1. POST `/auth/login` válido. 2. POST `/auth/mfa` con código TOTP válido. 3. Acceder a `/documents/`. | Sesión activa y evento `ALLOWED` en `audit_log`. | **PASSED** (`test_p01_login_valido_con_totp`) | `pytest` + `docs/resultados-pruebas.md` |
| P02 | Rechazo de contraseña incorrecta | BD inicializada y sembrada | 1. POST `/auth/login` con contraseña errónea. 2. Revisar `audit_log`. | Acceso denegado (401), sin sesión, evento `FAILED`. | **PASSED** (`test_p02_login_contrasena_incorrecta`) | `pytest` + `docs/resultados-pruebas.md` |
| P03 | Rechazo de código TOTP inválido | Usuario pasó primer factor | 1. POST `/auth/mfa` con código incorrecto. 2. Intentar ruta protegida (`/auth/mfa/setup`). | Acceso denegado (401), sesión no autenticada, redirección a login, evento `FAILED`. | **PASSED** (`test_p03_totp_invalido`) | `pytest` + `docs/resultados-pruebas.md` |

## 6. Evidencias a capturar
- [ ] **Captura de pantalla:** formulario de login y mensaje de error ante credenciales inválidas (P02).
- [ ] **Captura de pantalla:** vista `/auth/mfa/setup` con código QR (P01).
- [ ] **Captura de pantalla:** vista `/admin/users` mostrando el listado y alta de usuario.
- [x] Salida de `.venv/bin/pytest tests/test_m1_auth.py -v` en verde (4 passed).

## 7. Limitaciones conocidas
- No se implementa bloqueo temporal (*rate limiting*) tras múltiples intentos fallidos de login o TOTP.
- No incluye recuperación de contraseña por correo electrónico (fuera del alcance sin servicios externos).
- La vista `/admin/users` depende de que el Módulo 3 implemente la política real de `authorize(user, "manage_users", "users")`; mientras el Módulo 3 esté en stub, cualquier usuario autenticado puede pasar la comprobación de autorización.
