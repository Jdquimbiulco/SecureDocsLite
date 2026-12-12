"""Módulo 2: Documentos y cifrado (Jerson)."""

from flask import Blueprint

bp = Blueprint(
    "m2_documents",
    __name__,
    template_folder="templates",
)

from app.modules.m2_documents import routes  # noqa: E402, F401
