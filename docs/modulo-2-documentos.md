# Módulo 2: Documentos y cifrado

- **Responsable:** Jerson
- **Rama:** `feature/m2-documents`
- **Carpeta:** `app/modules/m2_documents/`

## 1. Objetivo
Implementar la subida, listado, descarga y verificación de integridad de documentos, protegiendo la confidencialidad e integridad en reposo mediante **AES-256-GCM** y **SHA-256**.

## 2. Requerimientos funcionales (RF) cubiertos
- [ ] RF-06: Subida de archivos con validación de tamaño/extensión y almacenamiento cifrado en `storage/`.
- [ ] RF-07: Cifrado AES-256-GCM con nonce aleatorio único de 12 bytes usando la clave maestra `keys/aes_master.key`.
- [ ] RF-08: Cálculo y almacenamiento de `sha256` en la tabla `documents`.
- [ ] RF-09: Descarga con descifrado en memoria y verificación de tag GCM / hash SHA-256.
- [ ] RF-10: Verificación de integridad bajo demanda y script `scripts/tamper.py` para demostración.

## 3. Decisiones de diseño
- *(Documentar formato de almacenamiento del ciphertext, generación de nombres aleatorios con UUID en `stored_filename`, manejo de `InvalidTag`, protección contra path traversal, etc.)*

## 4. Cómo probar
```bash
DEV_FAKE_USER=admin python run.py
pytest tests/test_m2_documents.py
```

## 5. Tabla de pruebas

| ID | Objetivo | Precondiciones | Pasos | Resultado esperado | Resultado obtenido | Evidencia |
| --- | --- | --- | --- | --- | --- | --- |
| P04 | Cifrado en reposo y descarga íntegra | `keys/aes_master.key` generada, BD lista | 1. Subir archivo. 2. Inspeccionar archivo en `storage/`. 3. Descargar y comparar SHA-256. | En disco no aparece texto plano; descarga idéntica byte a byte. | *Pendiente* | *Pendiente* |
| P05 | Detección de manipulación (GCM/SHA-256) | Archivo subido en P04 | 1. Ejecutar `scripts/tamper.py` sobre el archivo cifrado. 2. Verificar integridad o descargar. | Alteración detectada; no se entrega archivo corrupto; evento en `audit_log`. | *Pendiente* | *Pendiente* |

## 6. Evidencias a capturar
- [ ] **Captura de pantalla:** vista de lista de documentos y detalle con SHA-256.
- [ ] **Captura de pantalla / terminal:** comparación entre archivo original y archivo cifrado en `storage/` (P04).
- [ ] **Captura de pantalla:** alerta de integridad comprometida tras ejecutar `scripts/tamper.py` (P05).
- [ ] Salida de `pytest tests/test_m2_documents.py` en verde.

## 7. Limitaciones conocidas
- *(Anotar p. ej. gestión de clave maestra en archivo local sin KMS/HSM ni rotación automática de claves.)*
