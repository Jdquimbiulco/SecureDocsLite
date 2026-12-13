# Resultados de Pruebas — SecureDocs Lite

> Generado automáticamente por `pytest` (`tests/conftest.py`) el 2026-12-13 00:51:16 UTC.

| ID | Objetivo | Resultado | Estado |
| --- | --- | --- | --- |
| P01 | Login válido con contraseña Argon2 y verificación TOTP | Prueba aprobada. | **PASSED** |
| P02 | Rechazo de login con contraseña incorrecta y auditoría FAILED | Prueba aprobada. | **PASSED** |
| P03 | Rechazo de código TOTP inválido en verificación MFA | Prueba aprobada. | **PASSED** |
| P04 | Subida, cifrado AES-256-GCM en disco y descarga íntegra | Prueba aprobada. | **PASSED** |
| P05 | Detección de manipulación en archivo cifrado (GCM y SHA-256) | Prueba aprobada. | **PASSED** |
| P06 | Firma RSA-3072 y verificación exitosa sobre hash SHA-256 | pendiente módulo 4 | **SKIPPED** |
| P07 | Rechazo de firma RSA cuando el archivo o hash es alterado | pendiente módulo 4 | **SKIPPED** |
| P08 | Denegación RBAC/ABAC a documento ajeno y firma no asignada | Prueba aprobada. | **PASSED** |
| P09 | Acceso permitido mediante regla ABAC explícita (document_access) | Prueba aprobada. | **PASSED** |
| P11 | Registro y visualización de eventos en audit_log (solo admin) | Prueba aprobada. | **PASSED** |
| test_audit_log_contrato_y_timestamp_utc |  | Prueba aprobada. | **PASSED** |
| test_clasificacion_desconocida_y_metadatos_corruptos |  | Prueba aprobada. | **PASSED** |
| test_create_user_y_admin_users | Verifica el contrato create_user() y la vista /admin/users con sesión real. | Prueba aprobada. | **PASSED** |
| test_entradas_y_etiquetas_invalidas_denegadas |  | Prueba aprobada. | **PASSED** |
| test_fallo_de_auditoria_no_concede_permiso |  | Prueba aprobada. | **PASSED** |
| test_fallos_de_lookup_deniegan_y_registran_failed |  | Prueba aprobada. | **PASSED** |
| test_firma_solo_gerente_asignado |  | Prueba aprobada. | **PASSED** |
| test_identificadores_fuera_de_rango_se_deniegan |  | Prueba aprobada. | **PASSED** |
| test_listado_documental_filtrado_por_autorizacion | La colección /documents/ solo muestra metadatos autorizados (M2 + M3). | Prueba aprobada. | **PASSED** |
| test_matriz_lectura_documental |  | Prueba aprobada. | **PASSED** |
| test_metadatos_dict_no_son_confiables |  | Prueba aprobada. | **PASSED** |
| test_p08_p09_p11_sesion_real_mfa | Autorización HTTP tras contraseña y TOTP reales, sin DEV_FAKE_USER. | Prueba aprobada. | **PASSED** |
| test_propiedad_admin_gerente_no_depende_departamento |  | Prueba aprobada. | **PASSED** |
| test_rbac_acciones_administrativas_y_upload |  | Prueba aprobada. | **PASSED** |
| test_vista_auditoria_filtros_validacion_e_injection |  | Prueba aprobada. | **PASSED** |
| test_vista_auditoria_paginacion_y_escaping_html |  | Prueba aprobada. | **PASSED** |

> Nota: `P10` (captura de tráfico TLS con Wireshark) es una prueba manual documentada en `docs/modulo-4-firma-https.md`.
