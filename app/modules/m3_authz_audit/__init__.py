"""Módulo 3: Autorización y auditoría (Erickoso)."""

from flask import Blueprint

bp = Blueprint(
    "m3_authz_audit",
    __name__,
    template_folder="templates",
)

from app.modules.m3_authz_audit import routes  # noqa: E402, F401
