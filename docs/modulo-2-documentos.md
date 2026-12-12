# Módulo 2: Documentos y cifrado

- **Responsable:** Jerson
- **Rama:** `feature/m2-documents`
- **Carpeta:** `app/modules/m2_documents/`

## 1. Objetivo
Implementar la subida, listado, descarga y verificación de integridad de documentos, protegiendo la confidencialidad e integridad en reposo mediante **AES-256-GCM** y **SHA-256**.

## 2. Requerimientos funcionales (RF) cubiertos
- [x] RF-06: Subida de archivos con validación de tamaño/extensión y almacenamiento cifrado en `storage/`.
- [x] RF-07: Cifrado AES-256-GCM con nonce aleatorio único de 12 bytes usando la clave maestra `keys/aes_master.key`.
- [x] RF-08: Cálculo y almacenamiento de `sha256` en la tabla `documents`.
- [x] RF-09: Descarga con descifrado en memoria y verificación de tag GCM / hash SHA-256.
- [x] RF-10: Verificación de integridad bajo demanda y script `scripts/tamper.py` para demostración.

## 3. Decisiones de diseño
- **Cifrado:** `cryptography.hazmat.primitives.ciphers.aead.AESGCM` con clave de 32 bytes (AES-256) y `nonce` de 12 bytes generado con `os.urandom` en cada operación. El valor devuelto por `encrypt_bytes` es `(nonce, ciphertext)`; el ciphertext incluye la etiqueta de autenticación GCM (tag) al final.
- **Clave maestra:** se lee de `KEYS_DIR/aes_master.key` (config Flask; por defecto `keys/aes_master.key`). Si no existe, se genera una clave de 32 bytes con permisos restrictivos para no bloquear el desarrollo ni las pruebas aisladas.
- **Formato en disco:** `storage/<uuid4_hex>.bin`. Solo se escribe el ciphertext. El `nonce` se guarda en `documents.nonce` como hexadecimal (24 caracteres = 12 bytes) y el `sha256` del contenido original en `documents.sha256`.
- **Anti path traversal:** `original_filename` se sanea con `secure_filename`; el nombre almacenado es un UUID4 generado por el servidor. Además se resuelve la ruta y se exige que su directorio padre sea exactamente `STORAGE_DIR`.
- **Integridad:** en descarga y verificación se descifra (falla con `InvalidTag` si hubo alteración) y luego se compara el SHA-256 calculado con el registrado usando `hmac.compare_digest`.
- **Manejo de errores:** una descarga con integridad comprometida responde **HTTP 409** y **no entrega contenido**; se registra un evento `FAILED` en `audit_log` (acción `download` / `verify_integrity`).
- **Base de datos:** INSERT de metadatos con SQL parametrizado; clasificación validada contra `CLASSIFICATIONS`; gerente asignado validado con `app.shared.repo.get_user`.
- **Formularios:** CSRF global de Flask-WTF (`csrf_token()` en las plantillas) y `MAX_CONTENT_LENGTH` de 10 MB definido en `Config`.
- **Documentos semilla:** los 3 documentos de `scripts/seed.py` son solo metadatos; la vista de detalle avisa cuando su archivo cifrado no existe en `storage/`.

## 4. Cómo probar
```bash
DEV_FAKE_USER=admin python run.py
pytest tests/test_m2_documents.py
python scripts/tamper.py <stored_filename> --offset 0
```

## 5. Tabla de pruebas

| ID | Objetivo | Precondiciones | Pasos | Resultado esperado | Resultado obtenido | Evidencia |
| --- | --- | --- | --- | --- | --- | --- |
| P04 | Cifrado en reposo y descarga íntegra | Clave AES disponible, BD lista | 1. Subir archivo. 2. Inspeccionar archivo en `storage/`. 3. Descargar y comparar SHA-256. | En disco no aparece texto plano; descarga idéntica byte a byte. | **PASSED**: el archivo en disco no contiene el texto plano y la descarga coincide byte a byte con su SHA-256. | `pytest tests/test_m2_documents.py` |
| P05 | Detección de manipulación (GCM/SHA-256) | Archivo subido en P04 | 1. Ejecutar `scripts/tamper.py` sobre el archivo cifrado. 2. Verificar integridad o descargar. | Alteración detectada; no se entrega archivo corrupto; evento en `audit_log`. | **PASSED**: verificación reporta integridad comprometida, descarga responde 409 y se registra `FAILED` en `audit_log`. | `pytest tests/test_m2_documents.py` |

## 6. Evidencias a capturar
- [ ] **Captura de pantalla:** vista de lista de documentos y detalle con SHA-256.
- [ ] **Captura de pantalla / terminal:** comparación entre archivo original y archivo cifrado en `storage/` (P04).
- [ ] **Captura de pantalla:** alerta de integridad comprometida tras ejecutar `scripts/tamper.py` (P05).
- [x] Salida de `pytest tests/test_m2_documents.py` en verde (`2 passed`).

## 7. Limitaciones conocidas
- La clave maestra vive en un archivo local (`keys/aes_master.key`) sin KMS/HSM ni rotación automática. En un entorno real debería gestionarse fuera del repositorio y rotarse periódicamente.
- Se usa una única clave para todos los documentos; no hay cifrado por documento con clave derivada.
- El archivo se procesa completo en memoria (adecuado para el límite de 10 MB del proyecto, no para archivos muy grandes).
- El cifrado protege los datos en reposo; para la transmisión se delega en HTTPS/TLS (Módulo 4).
- La autorización real depende del Módulo 3; mientras `authorize()` sea un stub, las rutas no bloquean por RBAC/ABAC.
