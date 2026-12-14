# Resultados de Pruebas — SecureDocs Lite

> Generado automáticamente por `pytest` (`tests/conftest.py`) el 2026-12-13 23:32:30 UTC.

| ID | Objetivo | Resultado | Estado |
| --- | --- | --- | --- |
| P01 | Login válido con contraseña Argon2 y verificación TOTP | Prueba aprobada. | **PASSED** |
| P02 | Rechazo de login con contraseña incorrecta y auditoría FAILED | Prueba aprobada. | **PASSED** |
| P03 | Rechazo de código TOTP inválido en verificación MFA | Prueba aprobada. | **PASSED** |
| test_create_user_y_admin_users | Verifica el contrato create_user() y la vista /admin/users con sesión real. | Prueba aprobada. | **PASSED** |
| test_totp_anti_replay_rechaza_codigo_reutilizado | Verifica que un mismo código TOTP no pueda reutilizarse dos veces. | Prueba aprobada. | **PASSED** |

> Nota: `P10` (captura de tráfico TLS con Wireshark) es una prueba manual documentada en `docs/modulo-4-firma-https.md`.
