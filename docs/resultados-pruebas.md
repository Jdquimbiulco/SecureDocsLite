# Resultados de Pruebas — SecureDocs Lite

> Generado automáticamente por `pytest` (`tests/conftest.py`) el 2026-12-12 07:19:48 UTC.

| ID | Objetivo | Resultado | Estado |
| --- | --- | --- | --- |
| P01 | Login válido con contraseña Argon2 y verificación TOTP | Prueba aprobada. | **PASSED** |
| P02 | Rechazo de login con contraseña incorrecta y auditoría FAILED | Prueba aprobada. | **PASSED** |
| P03 | Rechazo de código TOTP inválido en verificación MFA | Prueba aprobada. | **PASSED** |
| P04 | Subida, cifrado AES-256-GCM en disco y descarga íntegra | pendiente módulo 2 | **SKIPPED** |
| P05 | Detección de manipulación en archivo cifrado (GCM y SHA-256) | pendiente módulo 2 | **SKIPPED** |
| P06 | Firma RSA-3072 y verificación exitosa sobre hash SHA-256 | pendiente módulo 4 | **SKIPPED** |
| P07 | Rechazo de firma RSA cuando el archivo o hash es alterado | pendiente módulo 4 | **SKIPPED** |
| P08 | Denegación RBAC/ABAC a documento confidencial de otro departamento | pendiente módulo 3 | **SKIPPED** |
| P09 | Acceso permitido mediante regla ABAC explícita (document_access) | pendiente módulo 3 | **SKIPPED** |
| P11 | Registro y visualización de eventos en audit_log (solo admin) | pendiente módulo 3 | **SKIPPED** |
| test_create_user_y_admin_users | Verifica el contrato create_user() y la vista /admin/users con sesión real. | Prueba aprobada. | **PASSED** |

> Nota: `P10` (captura de tráfico TLS con Wireshark) es una prueba manual documentada en `docs/modulo-4-firma-https.md`.
