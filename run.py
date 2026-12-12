"""Punto de entrada de SecureDocs Lite (lo refina el Módulo 4 - JaGuaquin).

Arranca Flask en https://127.0.0.1:5000 si existen keys/cert.pem y keys/key.pem.
Si no existen, arranca en HTTP con una advertencia visible en consola.
"""

from __future__ import annotations

import os
from pathlib import Path

from app import create_app
from app.config import Config

HOST = os.environ.get("FLASK_HOST", "127.0.0.1")
PORT = int(os.environ.get("FLASK_PORT", "5000"))


def main() -> None:
    app = create_app()
    keys_dir = Path(Config.KEYS_DIR)
    cert_file = keys_dir / "cert.pem"
    key_file = keys_dir / "key.pem"

    if cert_file.exists() and key_file.exists():
        ssl_context: tuple[str, str] | None = (str(cert_file), str(key_file))
        app.config["SESSION_COOKIE_SECURE"] = True
        print(f"[TLS] Iniciando SecureDocs Lite en https://{HOST}:{PORT}")
    else:
        ssl_context = None
        print("=" * 70)
        print("[ADVERTENCIA] No se encontraron keys/cert.pem y keys/key.pem.")
        print("[ADVERTENCIA] Arrancando en HTTP SIN CIFRADO solo para desarrollo.")
        print("[ADVERTENCIA] Ejecuta: bash scripts/gen_cert.sh")
        print("=" * 70)

    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host=HOST, port=PORT, ssl_context=ssl_context, debug=debug)


if __name__ == "__main__":
    main()
