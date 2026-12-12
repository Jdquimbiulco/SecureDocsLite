# Módulo 4: Firma RSA, HTTPS y Wireshark

- **Responsable:** JaGuaquin
- **Rama:** `feature/m4-signing-tls`
- **Carpeta:** `app/modules/m4_signing_tls/`

## 1. Objetivo
Implementar firma y verificación digital **RSA-3072 (PSS + SHA-256)** sobre el digest `sha256` almacenado en la tabla `documents`, asegurar el transporte mediante **HTTPS/TLS** con certificado autofirmado en `run.py`, y validar manualmente el cifrado en tránsito mediante **Wireshark** (caso P10).

## 2. Requerimientos funcionales (RF) cubiertos
- [ ] RF-14: Firmar el `sha256` registrado en `documents` y guardar la firma en la tabla `signatures`.
- [ ] RF-15: Verificar firma digital recalculando el SHA-256 del archivo subido por el usuario (sin depender del descifrado del Módulo 2).
- [ ] RF-16: Servir la aplicación sobre HTTPS usando `keys/cert.pem` y `keys/key.pem`.
- [ ] RF-17: Demostrar con Wireshark que el tráfico en el puerto 5000 viaja cifrado con TLS.

## 3. Decisiones de diseño
- *(Documentar uso de RSA-PSS con MGF1(SHA256) y salt length máximo, formato de almacenamiento BLOB en `signatures`, configuración de `ssl_context` en `run.py`, cookies `Secure`, etc.)*

## 4. Cómo probar
```bash
bash scripts/gen_cert.sh
python scripts/init_keys.py
DEV_FAKE_USER=admin python run.py
pytest tests/test_m4_signing_tls.py
```

## 5. Tabla de pruebas

| ID | Objetivo | Precondiciones | Pasos | Resultado esperado | Resultado obtenido | Evidencia |
| --- | --- | --- | --- | --- | --- | --- |
| P06 | Firma RSA-3072 y verificación válida | `keys/rsa_private.pem` y `rsa_public.pem` creadas | 1. Firmar hash de un documento. 2. Verificar con el mismo hash. | `verify_signature()` retorna `True` y se guarda en `signatures`. | *Pendiente* | *Pendiente* |
| P07 | Rechazo de firma ante alteración | Firma previa creada | 1. Alterar 1 byte del contenido y recalcular hash. 2. Verificar firma original. | `verify_signature()` retorna `False`. | *Pendiente* | *Pendiente* |
| P10 *(manual)* | Verificación de tráfico cifrado TLS en Wireshark | App ejecutándose en `https://127.0.0.1:5000` | 1. Capturar en interfaz loopback (`lo`) con filtro `tcp.port == 5000`. 2. Navegar / enviar POST de prueba. 3. Inspeccionar paquetes. | Solo se observan handshakes TLS y `Application Data` cifrado; nunca contraseñas ni texto plano. | *Pendiente* | *Pendiente* |

## 6. Procedimiento manual P10 (Wireshark)
1. Inicia la app con certificado TLS: `python run.py` (confirma `https://127.0.0.1:5000`).
2. Abre Wireshark y selecciona la interfaz de loopback (`lo` en Linux / `Adapter for loopback traffic capture` en Windows).
3. Aplica el filtro de visualización: `tcp.port == 5000`.
4. Realiza una petición desde el navegador (o `curl -k https://127.0.0.1:5000/documents/`).
5. Confirma la negociación `Client Hello` / `Server Hello` / `Application Data` (TLSv1.2 o TLSv1.3).
6. Usa **Follow → TCP Stream** y verifica que el contenido no sea legible en texto plano.

## 7. Evidencias a capturar
- [ ] **Captura de pantalla:** resultado de firma exitosa en `/signatures/<doc_id>/sign` (P06).
- [ ] **Captura de pantalla:** resultado de verificación fallida tras alterar archivo (P07).
- [ ] **Captura de pantalla:** Wireshark mostrando `TLS` y `Application Data` cifrado en `tcp.port == 5000` (P10).
- [ ] Salida de `pytest tests/test_m4_signing_tls.py` en verde.

## 8. Limitaciones conocidas
- Certificado autofirmado solo para entorno local/académico (el navegador muestra advertencia de confianza).
- La clave privada RSA se guarda sin passphrase en `keys/rsa_private.pem` para facilitar pruebas automatizadas.
