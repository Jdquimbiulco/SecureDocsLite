# Módulo 4: Firma digital RSA, HTTPS y Wireshark

- **Responsable:** JaGuaquin
- **Rama:** `feature/m4-signing-tls`
- **Carpeta:** `app/modules/m4_signing_tls/`
- **Requerimientos:** RF07 (firma digital) y RF09 (comunicación segura)
- **Pruebas:** P06, P07 y P10 (manual con Wireshark)
- **Evidencias:** [`docs/evidencias/`](evidencias/README.md)

## 1. Objetivo

Implementar firma y verificación digital **RSA-3072 (RSA-PSS + SHA-256)** sobre el
digest `sha256` almacenado en la tabla `documents`, servir la aplicación mediante
**HTTPS/TLS** con certificado autofirmado y demostrar con **Wireshark** que el
tráfico viaja cifrado y no se puede leer en texto plano.

## 2. Alcance implementado

| Componente | Implementación |
| --- | --- |
| Firma | `sign_hash(hash_hex)` firma los 32 bytes del SHA-256 con RSA-PSS + SHA-256 (MGF1-SHA256). |
| Verificación | `verify_signature(hash_hex, signature)` valida la firma con la clave pública; devuelve `False` ante cualquier alteración. |
| Persistencia | Cada firma se guarda en `signatures` (`document_id`, `signer_id`, `signed_hash`, `signature` BLOB, `created_at`). |
| Ruta de firma | `GET/POST /signatures/<doc_id>/sign` — solo el gerente asignado (RBAC del Módulo 3). |
| Ruta de verificación | `GET/POST /signatures/<doc_id>/verify` — recalcula el SHA-256 del archivo subido o verifica el hash firmado registrado. |
| Autorización | Se ejecuta siempre en el backend con `authorize()` del Módulo 3; denegación con HTTP 403. |
| Auditoría | `authorize()` registra ALLOWED/DENIED; los fallos de firma o verificación se registran como FAILED. |
| HTTPS | `run.py` arranca con `ssl_context` usando `keys/cert.pem` y `keys/key.pem`; activa cookies `Secure` y cabeceras de endurecimiento. |
| Certificado | `scripts/gen_cert.sh` genera un X.509 autofirmado con SAN `localhost` y `127.0.0.1`. |
| Evidencia TLS | Captura real en loopback analizada con Wireshark/tshark (ver evidencias). |

## 3. Decisiones de diseño

### 3.1 Firma RSA-PSS

- Se usa **RSA-3072** con esquema **PSS** (`MGF1` con SHA-256) y salt de longitud
  igual al digest (`PSS.DIGEST_LENGTH`), que es la configuración recomendada y
  verificable de forma determinista.
- Se firman directamente los **32 bytes** del SHA-256 registrado (`bytes.fromhex`),
  sin volver a hashear el hexadecimal. Así la firma cubre exactamente el digest
  que el Módulo 2 calculó al subir el documento.
- `sign_hash()` valida que el hash sea hexadecimal de 64 caracteres y falla de
  forma explícita si no existen las claves.
- `verify_signature()` es *fail-closed*: hash inválido, firma corrupta o clave
  pública ausente devuelven `False` (nunca una excepción que conceda acceso).

### 3.2 Claves

- `scripts/init_keys.py` genera `keys/rsa_private.pem` (PKCS#8, permisos `0600`)
  y `keys/rsa_public.pem` (`0644`).
- Las claves **no se versionan**: `.gitignore` excluye `keys/*`, `*.pem` y `*.key`.
- Para el entorno académico la clave privada se guarda sin passphrase; en
  producción debería protegerse con KMS/HSM o una passphrase.

### 3.3 Verificación en la interfaz

La ruta de verificación ofrece dos modos:

1. **Archivo subido:** calcula `hashlib.sha256` en memoria y verifica la firma
   contra ese digest. Si se altera un solo byte, el hash cambia y la firma falla
   (P07).
2. **Hash firmado registrado:** verifica la firma almacenada contra su propio
   `signed_hash`, útil para demostrar que la firma original es válida (P06).

No se descifra ni se lee el archivo del Módulo 2; el Módulo 4 solo trabaja con
metadatos (`documents.sha256`) y con el archivo que sube el usuario al verificar.

### 3.4 HTTPS y cabeceras

- Si existen `keys/cert.pem` y `keys/key.pem`, `run.py` arranca en
  `https://127.0.0.1:5000`; si no, muestra una advertencia y arranca en HTTP solo
  para desarrollo.
- Con TLS activo se fuerza `SESSION_COOKIE_SECURE=True`.
- Se agregan cabeceras `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` y
  `Strict-Transport-Security` (solo con TLS).
- El certificado es autofirmado, suficiente para el alcance académico; el
  navegador mostrará una advertencia de confianza.

## 4. Instalación y ejecución

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

python scripts/init_db.py
python scripts/init_keys.py     # claves AES-256 y RSA-3072
bash scripts/gen_cert.sh        # certificado TLS autofirmado
python scripts/seed.py          # usuarios y documentos ficticios

python run.py                   # https://127.0.0.1:5000
```

Para probar sin completar el login (solo desarrollo):

```bash
DEV_FAKE_USER=gerente python run.py
```

Credenciales semilla: `admin`, `gerente`, `empleado1`, `empleado2` con
contraseña `DevPassword123!` y TOTP en `keys/qr/<usuario>.png`.

## 5. Pruebas automatizadas

```bash
pytest tests/test_m4_signing_tls.py -v
```

Resultado: **2 passed**.

| ID | Objetivo | Pasos | Resultado esperado | Resultado obtenido | Evidencia |
| --- | --- | --- | --- | --- | --- |
| **P06** | Firma RSA-3072 y verificación válida | 1. Tomar el `sha256` del documento. 2. Firmarlo con `sign_hash()`. 3. Verificarlo. 4. Firmar por HTTP como gerente asignado y verificar. | `verify_signature()` devuelve `True`; la firma se guarda en `signatures` con `signer_id` y `signed_hash`. | **Aprobado.** Firma de 384 bytes, persistida y verificada; la ruta muestra «Firma válida». | `pytest`, `m4_p06_app_firma.png`, `m4_p06_app_verificacion_valida.png` |
| **P07** | Rechazo ante alteración | 1. Firmar el hash original. 2. Alterar 1 byte del contenido y recalcular SHA-256. 3. Verificar con la firma original. | `verify_signature()` devuelve `False`; la interfaz reporta firma no válida. | **Aprobado.** El archivo alterado produce un hash distinto y la verificación falla; se registra `verify_signature / FAILED` en auditoría. | `pytest`, `m4_p07_app_verificacion_fallida.png` |

Salida de referencia: [`docs/evidencias/m4_p06_p07_pytest.txt`](evidencias/m4_p06_p07_pytest.txt).

## 6. P10 — Captura y análisis con Wireshark

### 6.1 Procedimiento

1. Iniciar la app con certificado: `python run.py` y confirmar
   `https://127.0.0.1:5000`.
2. Capturar en loopback con Wireshark o tshark:

   ```bash
   sudo tshark -i lo -f "tcp port 5000" -w m4_p10_tls_loopback.pcapng
   ```

3. Realizar peticiones desde el navegador o con `curl -k` (login, firma,
   verificación, descarga).
4. Detener la captura y abrir el `.pcapng` en Wireshark.
5. Aplicar el filtro `tls`. Si el puerto 5000 no se diseca automáticamente:
   **Analizar → Decodificar como… → TCP port 5000 → TLS**.
6. Revisar `Client Hello`, `Server Hello`, `Change Cipher Spec` y
   `Application Data`. Usar **Follow → TCP Stream** para comprobar que el
   contenido es binario cifrado.

### 6.2 Resultado obtenido

- Se observaron **5 conexiones TLS 1.3** y **40 paquetes TLS**.
- Cipher suite negociada: `TLS_AES_256_GCM_SHA384` (`0x1302`).
- **0 paquetes HTTP** y **0 coincidencias** de cadenas como `csrf_token`,
  `Firma válida` o `POST /signatures` dentro de la captura.
- `Follow → TCP Stream` muestra únicamente bytes cifrados.
- Captura de pantalla: [`m4_p10_wireshark_tls.png`](evidencias/m4_p10_wireshark_tls.png).
- Captura completa: [`m4_p10_tls_loopback.pcapng`](evidencias/m4_p10_tls_loopback.pcapng).
- Análisis detallado: [`m4_p10_analisis_tshark.txt`](evidencias/m4_p10_analisis_tshark.txt).

**Conclusión:** la aplicación opera mediante HTTPS/TLS y el contenido de las
peticiones no es visible en texto plano; se cumple RF09/P10.

## 7. Evidencias

Directorio: [`docs/evidencias/`](evidencias/README.md)

- `m4_p06_app_firma.png` — firma registrada.
- `m4_p06_app_verificacion_valida.png` — P06 válida.
- `m4_p07_app_verificacion_fallida.png` — P07 alterada.
- `m4_p06_p07_pytest.txt` — salida de pytest.
- `m4_p10_wireshark_tls.png` — Wireshark mostrando TLS 1.3.
- `m4_p10_tls_loopback.pcapng` — captura de tráfico.
- `m4_p10_analisis_tshark.txt` — comandos y comprobaciones.
- `m4_tls_certificado.txt` — datos del certificado y cipher suite.

## 8. Limitaciones conocidas

- Certificado autofirmado solo para entorno local/académico; el navegador
  advierte que la CA no es de confianza.
- La clave privada RSA se guarda sin passphrase para facilitar las pruebas.
- El servidor de desarrollo de Flask/Werkzeug no debe usarse en producción; en
  un despliegue real se usaría un servidor WSGI con TLS terminado en un proxy.
- La firma cubre el digest registrado, no el archivo cifrado completo; la
  integridad del contenido se complementa con AES-GCM y SHA-256 del Módulo 2.
- Wireshark puede requerir «Decodificar como TCP 5000 → TLS» porque 5000 no es
  un puerto TLS estándar.
