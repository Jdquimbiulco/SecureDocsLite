"""Módulo 4: Firma RSA, HTTPS y Wireshark (JaGuaquin)."""

from flask import Blueprint

bp = Blueprint(
    "m4_signing_tls",
    __name__,
    template_folder="templates",
)

from app.modules.m4_signing_tls import routes  # noqa: E402, F401
