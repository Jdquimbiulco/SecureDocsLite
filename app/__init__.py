"""SecureDocs Lite - Application Factory (CONGELADO).

Cualquier cambio en este archivo requiere acuerdo previo de todo el equipo.
Registra los 4 blueprints de los módulos y la ruta raíz "/".
"""

from __future__ import annotations

from typing import Any

from dotenv import load_dotenv
from flask import Flask, redirect, url_for
from flask_wtf import CSRFProtect

from app import db
from app.config import Config

csrf = CSRFProtect()


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Crea y configura la aplicación Flask de SecureDocs Lite."""
    load_dotenv()

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)

    if test_config is not None:
        app.config.update(test_config)

    # Inicialización de extensiones y BD
    csrf.init_app(app)
    db.init_app(app)

    # Registro de los 4 blueprints (uno por módulo)
    from app.modules.m1_auth import bp as m1_bp
    from app.modules.m2_documents import bp as m2_bp
    from app.modules.m3_authz_audit import bp as m3_bp
    from app.modules.m4_signing_tls import bp as m4_bp

    app.register_blueprint(m1_bp)
    app.register_blueprint(m2_bp)
    app.register_blueprint(m3_bp)
    app.register_blueprint(m4_bp)

    # Context processor para mostrar el usuario actual en base.html
    @app.context_processor
    def inject_current_user() -> dict[str, Any]:
        from app.modules.m1_auth.service import current_user

        try:
            user = current_user()
        except Exception:
            user = None
        return {"current_user": user}

    # Ruta raíz: si no hay sesión activa redirige a login; si hay sesión, al panel de documentos
    @app.route("/")
    def index():
        from app.modules.m1_auth.service import current_user

        if current_user() is None:
            return redirect(url_for("m1_auth.login"))
        return redirect(url_for("m2_documents.list_docs"))

    return app
