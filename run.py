"""Punto de entrada de SecureDocs Lite (Módulo 4 - JaGuaquin).

Arranca Flask en https://127.0.0.1:5000 si existen keys/cert.pem y keys/key.pem.
Si no existen, arranca en HTTP con una advertencia visible en consola.

Variables de entorno útiles:
- FLASK_HOST / FLASK_PORT: host y puerto (por defecto 127.0.0.1:5000).
- FLASK_DEBUG=1: modo depuración (solo desarrollo local).
- SESSION_COOKIE_SECURE=1: fuerza cookies Secure (se activa solo con TLS).
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app import create_app
from app.config import Config

HOST = os.environ.get("FLASK_HOST", "127.0.0.1")
PORT = int(os.environ.get("FLASK_PORT", "5000"))


def _print_certificate_info(cert_file: Path) -> None:
    """Muestra vigencia y huella del certificado TLS para las evidencias (P10)."""
    try:
        cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
        not_after = getattr(cert, "not_valid_after_utc", None)
        not_before = getattr(cert, "not_valid_before_utc", None)
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        common_name = cert.subject.get_attributes_for_oid(
            x509.NameOID.COMMON_NAME
        )[0].value
        print(f"[TLS] Certificado CN={common_name}")
        if not_before is not None and not_after is not None:
            print(f"[TLS] Vigencia: {not_before:%Y-%m-%d} → {not_after:%Y-%m-%d} (UTC)")
        print(f"[TLS] Huella SHA-256: {fingerprint}")
    except Exception as exc:  # La app igualmente intentará arrancar con TLS.
        print(f"[TLS] No se pudo leer el certificado ({type(exc).__name__}): {exc}")


def _install_security_headers(app, tls_enabled: bool) -> None:
    """Cabeceras de endurecimiento básicas para el entorno académico."""

    @app.after_request
    def _headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), camera=(), microphone=()"
        )
        response.headers.setdefault("Cache-Control", "no-store")
        if tls_enabled:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=86400"
            )
        return response


def main() -> None:
    app = create_app()
    keys_dir = Path(Config.KEYS_DIR)
    cert_file = keys_dir / "cert.pem"
    key_file = keys_dir / "key.pem"

    tls_enabled = cert_file.exists() and key_file.exists()
    if tls_enabled:
        ssl_context: tuple[str, str] | None = (str(cert_file), str(key_file))
        app.config["SESSION_COOKIE_SECURE"] = True
        print(f"[TLS] Iniciando SecureDocs Lite en https://{HOST}:{PORT}")
        _print_certificate_info(cert_file)
        print("[TLS] En Wireshark usa el filtro: tcp.port == 5000")
    else:
        ssl_context = None
        print("=" * 70)
        print("[ADVERTENCIA] No se encontraron keys/cert.pem y keys/key.pem.")
        print("[ADVERTENCIA] Arrancando en HTTP SIN CIFRADO solo para desarrollo.")
        print("[ADVERTENCIA] Ejecuta: bash scripts/gen_cert.sh")
        print("=" * 70)

    _install_security_headers(app, tls_enabled)

    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host=HOST, port=PORT, ssl_context=ssl_context, debug=debug)


if __name__ == "__main__":
    main()
