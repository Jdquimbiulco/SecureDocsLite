# Evidencias — Módulo 4 (Firma RSA, HTTPS y Wireshark)

Responsable: **JaGuaquin**

| Archivo | Prueba | Descripción |
| --- | --- | --- |
| `m4_p06_app_firma.png` | P06 | Pantalla de firma con la firma RSA registrada (384 bytes, RSA-3072). |
| `m4_p06_app_verificacion_valida.png` | P06 | Verificación exitosa de la firma registrada. |
| `m4_p07_app_verificacion_fallida.png` | P07 | Verificación fallida tras subir un archivo alterado (1 byte). |
| `m4_p06_p07_pytest.txt` | P06, P07 | Salida de `pytest tests/test_m4_signing_tls.py -v`. |
| `m4_p10_wireshark_tls.png` | P10 | Wireshark con filtro `tls`: Client Hello, Server Hello y Application Data (TLS 1.3). |
| `m4_p10_tls_loopback.pcapng` | P10 | Captura real del tráfico de la app en `https://127.0.0.1:5000` (interfaz loopback). |
| `m4_p10_analisis_tshark.txt` | P10 | Comandos, filtros, handshake y comprobación de ausencia de HTTP en claro. |
| `m4_tls_certificado.txt` | RF09 | Datos del certificado autofirmado (SAN, vigencia, huella SHA-256) y cipher suite. |

## Reproducir la captura P10

```bash
# 1) Iniciar la aplicación con HTTPS
python run.py

# 2) Capturar en loopback mientras se navega o se usa curl
sudo tshark -i lo -f "tcp port 5000" -w m4_p10_tls_loopback.pcapng

# 3) Abrir en Wireshark con Decode As TLS y filtro:
#    tls
```

> La captura contiene únicamente tráfico local de prueba con datos ficticios.
> No se incluyen claves privadas, contraseñas ni documentos reales.
